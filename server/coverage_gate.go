package server

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"

	"github.com/wpsec/ARTEX-local/db"
)

func coverageGateConfig() (threshold float64, minAssets, batch, maxRounds int) {
	threshold, minAssets, batch, maxRounds = 70, 8, 12, 12
	if v, err := strconv.ParseFloat(os.Getenv("ARTEX_COVERAGE_GATE_PCT"), 64); err == nil && v > 0 && v <= 100 {
		threshold = v
	}
	if v, err := strconv.Atoi(os.Getenv("ARTEX_COVERAGE_GATE_MIN_ASSETS")); err == nil && v > 0 {
		minAssets = v
	}
	if v, err := strconv.Atoi(os.Getenv("ARTEX_COVERAGE_GATE_BATCH")); err == nil && v > 0 && v <= 50 {
		batch = v
	}
	if v, err := strconv.Atoi(os.Getenv("ARTEX_COVERAGE_GATE_MAX_ROUNDS")); err == nil && v >= 0 && v <= 100 {
		maxRounds = v
	}
	return
}

// coverageGateDecision is pure so the stop/continue threshold can be tested
// without PostgreSQL. It only gates tasks that have a real in-scope asset set.
func coverageGateDecision(enabled bool, cov *db.Coverage, threshold float64, minAssets, attempts, maxRounds int) (bool, float64) {
	if !enabled || cov == nil || cov.Denominator < minAssets || cov.Tested >= cov.Denominator || attempts >= maxRounds {
		return false, 0
	}
	pct := 0.0
	if cov.Denominator > 0 {
		pct = float64(cov.Tested) * 100 / float64(cov.Denominator)
	}
	if pct >= threshold {
		return false, pct
	}
	return true, pct
}

// coverageGateExhausted identifies the terminal case where coverage is still
// below target but the bounded continuation budget is used up. The engine still
// finishes the task, but must surface the gap instead of silently stopping.
func coverageGateExhausted(enabled bool, cov *db.Coverage, threshold float64, minAssets, attempts, maxRounds int) bool {
	if !enabled || cov == nil || cov.Denominator < minAssets || cov.Tested >= cov.Denominator || maxRounds <= 0 || attempts < maxRounds {
		return false
	}
	return float64(cov.Tested)*100/float64(cov.Denominator) < threshold
}

func coverageGateAttempts(e *Engine, taskID string) int {
	if v, ok := e.coverageGates.Load(taskID); ok {
		if p, ok := v.(*int); ok && p != nil {
			return *p
		}
	}
	return 0
}

func bumpCoverageGateAttempts(e *Engine, taskID string) int {
	v, _ := e.coverageGates.LoadOrStore(taskID, new(int))
	p := v.(*int)
	*p++
	return *p
}

// tryCoverageGate turns a premature "all goals/frontier done" into a bounded
// coverage continuation: one open coverage goal plus a batch of priority-8
// intents for untested in-scope assets. It returns true when the caller must
// keep the task running instead of transitioning it to done.
func (e *Engine) tryCoverageGate(t *Task) bool {
	if e == nil || t == nil || t.Store == nil || e.m == nil || e.m.assets == nil || !t.CoverageEnabled {
		return false
	}
	threshold, minAssets, batch, maxRounds := coverageGateConfig()
	if maxRounds <= 0 {
		return false
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return false
	}
	cov, err := e.m.assets.TaskCoverageWithSources(taskID)
	if err != nil {
		log.Printf("[coverage-gate] task %s 读取覆盖度失败: %v", t.ID, err)
		return false
	}
	attempts := coverageGateAttempts(e, t.ID)
	low, pct := coverageGateDecision(true, cov, threshold, minAssets, attempts, maxRounds)
	if !low {
		if coverageGateExhausted(true, cov, threshold, minAssets, attempts, maxRounds) {
			pct = float64(cov.Tested) * 100 / float64(cov.Denominator)
			msg := fmt.Sprintf("覆盖度门槛：已完成 %d 轮补测，当前覆盖率 %.1f%%（%d/%d）仍低于目标 %.0f%%；任务即将结束，建议人工复核后决定是否继续深挖。", attempts, pct, cov.Tested, cov.Denominator, threshold)
			log.Printf("[coverage-gate] task %s %s", t.ID, msg)
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: msg})
			t.Notify()
		}
		return false
	}
	// Skip assets already queued by an earlier gate (an intent may have been
	// cancelled without producing a fact, so "untested" alone is not enough).
	existing := map[string]bool{}
	if nodes, err := t.Store.ListByKind("intent", 10000); err == nil {
		for _, n := range nodes {
			if n.Origin != "coverage_gate" {
				continue
			}
			var p struct {
				CoverageMarker string `json:"coverage_marker"`
			}
			if json.Unmarshal(n.Payload, &p) == nil && p.CoverageMarker != "" {
				existing[p.CoverageMarker] = true
			}
		}
	} else {
		log.Printf("[coverage-gate] task %s 读取已有补测意图失败（继续并按资产去重）: %v", t.ID, err)
	}
	// Walk past assets already queued in earlier rounds so a batch of twelve
	// never blocks discovery of the remaining untested assets.
	pending := make([]db.CoverageAsset, 0, batch)
	total := 0
	for offset := 0; len(pending) < batch; {
		page, count, listErr := e.m.assets.ListUntestedAssetsWithSources(taskID, "", batch, offset)
		if listErr != nil {
			log.Printf("[coverage-gate] task %s 读取未测资产失败: %v", t.ID, listErr)
			return false
		}
		total = count
		if len(page) == 0 {
			break
		}
		for _, a := range page {
			if len(pending) >= batch {
				break
			}
			if !existing[fmt.Sprintf("coverage_gate:asset:%d", a.ID)] {
				pending = append(pending, a)
			}
		}
		offset += len(page)
		if offset >= total {
			break
		}
	}
	if len(pending) == 0 {
		if total == 0 {
			return false
		}
		// Every untested asset already has an earlier intent. Earlier intents
		// finished without raising coverage, so retry the first batch in a new
		// bounded round instead of spinning on the same check forever.
		retry, _, retryErr := e.m.assets.ListUntestedAssetsWithSources(taskID, "", batch, 0)
		if retryErr != nil || len(retry) == 0 {
			if retryErr != nil {
				log.Printf("[coverage-gate] task %s 准备重试补测资产失败: %v", t.ID, retryErr)
			}
			return false
		}
		pending = retry
	}
	nextAttempt := bumpCoverageGateAttempts(e, t.ID)
	goalText := fmt.Sprintf("覆盖度巡检（第 %d/%d 轮）：当前已测 %d/%d（%.1f%%），低于目标 %.0f%%。继续对未测的 %d 项在范围资产执行基础探测、指纹与入口验证，并用事实锚定和证据记录更新覆盖度；不得仅因已有目标已达成就提前结束。", nextAttempt, maxRounds, cov.Tested, cov.Denominator, pct, threshold, total)
	goalID, err := t.Store.AddGoal(map[string]any{"text": goalText, "coverage_gate": true, "attempt": nextAttempt, "pct": pct, "threshold": threshold}, "coverage_gate")
	if err != nil {
		log.Printf("[coverage-gate] task %s 创建覆盖度目标失败: %v", t.ID, err)
		return false
	}
	created := 0
	for _, a := range pending {
		marker := fmt.Sprintf("coverage_gate:asset:%d", a.ID)
		summary := fmt.Sprintf("覆盖度补测：对未测资产 %s（%s）执行授权范围内的基础探测、指纹与高风险入口验证；将结果记录为事实并给出证据，不要重复已完成的测试或直接假定已完成。", a.Label, a.Type)
		payload := map[string]any{"summary": summary, "asset_ids": []int64{a.ID}, "coverage_marker": marker, "coverage_gate": true}
		intentID, err := t.Store.AddIntent(payload, 8, []int64{a.ID}, "coverage_gate")
		if err != nil {
			log.Printf("[coverage-gate] task %s 创建资产 %d 意图失败: %v", t.ID, a.ID, err)
			continue
		}
		if origin, _ := t.Store.OriginFactID(); origin > 0 {
			if linkErr := t.Store.Link(origin, db.RelDerivedFrom, intentID); linkErr != nil {
				log.Printf("[coverage-gate] task %s 关联意图血缘失败: %v", t.ID, linkErr)
			}
		}
		created++
	}
	if created == 0 {
		// Do not leave a goal whose only purpose was to drive these intents.
		if err := t.Store.SetNodeState(goalID, "abandoned"); err != nil {
			log.Printf("[coverage-gate] task %s 回收空覆盖度目标失败: %v", t.ID, err)
		}
		return false
	}
	msg := fmt.Sprintf("覆盖度门槛：当前 %.1f%%（%d/%d），低于目标 %.0f%%；已生成覆盖度目标与 %d 条补测意图（第 %d/%d 轮），继续执行而不是结束任务。", pct, cov.Tested, cov.Denominator, threshold, created, nextAttempt, maxRounds)
	log.Printf("[coverage-gate] task %s %s", t.ID, msg)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: msg})
	t.Notify()
	return true
}
