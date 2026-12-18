package agent

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/wpsec/ARTEX-local/db"
)

func findingFollowupSuggestions(findingID int64, vulnClass, name, summary, severity string) []string {
	kind := strings.ToLower(strings.Join([]string{vulnClass, name, summary}, " "))
	if strings.Contains(kind, "xss") || strings.Contains(kind, "跨站脚本") || strings.Contains(kind, "script") {
		return []string{
			fmt.Sprintf("深挖漏洞 #%d（XSS）：验证 HttpOnly/会话 Cookie 保护、CSP 与实际浏览器执行/弹窗证据；优先使用 browser_xss_verify 或等价 Playwright 无头浏览器，无法执行时如实说明原因。", findingID),
			fmt.Sprintf("深挖漏洞 #%d（XSS）：检查存储型触发与利用链（窃取会话、CSP 绕过、敏感操作），并用 waf_payload_variants 测试基础 WAF/过滤规避；把新证据绑定 traffic_id。", findingID),
		}
	}
	generic := fmt.Sprintf("深挖漏洞 #%d（%s / %s）：基于 finding 的 PoC 扩大影响范围——测试相邻参数/接口、权限提升与利用链，记录增量证据并绑定 traffic_id。", findingID, vulnClass, name)
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev == "critical" || sev == "high" || strings.Contains(kind, "sql") || strings.Contains(kind, "rce") || strings.Contains(kind, "ssrf") || strings.Contains(kind, "命令注入") || strings.Contains(kind, "waf") {
		return []string{
			generic,
			fmt.Sprintf("深挖漏洞 #%d（%s）：尝试 WAF/过滤规避、替代编码或载荷变体（waf_payload_variants），确认是否可稳定复现并评估横向影响；遇到 420/429/403 WAF 响应先查 traffic_waf_state 并等待退避。", findingID, vulnClass),
		}
	}
	return []string{generic}
}

// autoFollowupIntents creates one or two escalation intents after a finding is
// recorded. Markers are persisted in each intent payload so a repeated report of
// the same finding never duplicates the follow-ups.
func (t *ToolSet) autoFollowupIntents(recorded *db.RecordedFinding, in db.RecordFindingInput) []int64 {
	if t == nil || t.ts == nil || recorded == nil || recorded.NodeID <= 0 {
		return nil
	}
	suggestions := findingFollowupSuggestions(recorded.FindingID, in.VulnClass, in.Name, in.Summary, in.Severity)
	if len(suggestions) == 0 {
		return nil
	}
	prefix := fmt.Sprintf("finding_followup:%d:", recorded.FindingID)
	existing := map[string]bool{}
	if nodes, err := t.ts.ListByKind("intent", 10000); err == nil {
		for _, n := range nodes {
			if n.Origin != "finding_followup" {
				continue
			}
			var p struct {
				Marker string `json:"finding_followup_marker"`
			}
			if json.Unmarshal(n.Payload, &p) == nil && strings.HasPrefix(p.Marker, prefix) {
				existing[p.Marker] = true
			}
		}
	} else {
		log.Printf("[finding-followup] 读取已有深挖意图失败: %v", err)
	}
	ids := make([]int64, 0, len(suggestions))
	for i, text := range suggestions {
		marker := fmt.Sprintf("%s%d", prefix, i)
		if existing[marker] {
			continue
		}
		payload := map[string]any{
			"summary":                 text,
			"finding_id":              recorded.FindingID,
			"finding_node_id":         recorded.NodeID,
			"finding_followup_marker": marker,
			"auto_generated":          true,
		}
		if len(in.AssetIDs) > 0 {
			payload["asset_ids"] = in.AssetIDs
		}
		id, err := t.ts.AddIntent(payload, 7, in.AssetIDs, "finding_followup")
		if err != nil {
			log.Printf("[finding-followup] finding %d 创建深挖意图失败: %v", recorded.FindingID, err)
			continue
		}
		if err := t.ts.Link(recorded.NodeID, db.RelDerivedFrom, id); err != nil {
			log.Printf("[finding-followup] finding %d 关联派生意图 %d 失败: %v", recorded.FindingID, id, err)
		}
		ids = append(ids, id)
	}
	if len(ids) > 0 && t.notify != nil {
		t.notify()
	}
	return ids
}
