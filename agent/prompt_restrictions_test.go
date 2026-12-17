package agent

import (
	"strings"
	"testing"
)

func TestPlannerDefaultHasNoLegacyHardLimits(t *testing.T) {
	for _, banned := range []string{
		"**只在确有未被覆盖的新方向时**补充探索意图",
		"本轮产物只能是【生成/说清意图】或【判定目标】",
		"三条硬边界",
		"【禁止】再自己探测",
		"禁止重试",
		"不得自行把候选登记为 finding",
		"网络安全平台授权渗透测试系统的",
	} {
		if strings.Contains(plannerDefaultTmpl, banned) {
			t.Errorf("plannerDefaultTmpl still contains legacy limit %q", banned)
		}
	}
	for _, want := range []string{
		"直接对目标做探测、枚举、利用验证或补充取证",
		"也可以直接动手查证",
		"确认后可直接 report_finding 登记",
	} {
		if !strings.Contains(plannerDefaultTmpl, want) {
			t.Errorf("plannerDefaultTmpl is missing relaxed guidance %q", want)
		}
	}
}

func TestStripLegacyPromptRestrictionsRewritesPersistedPlannerAndWorker(t *testing.T) {
	legacy := plannerPreviousDefaultTmpl + "\n" + workerPreviousDefaultTmpl
	cleaned := StripLegacyPromptRestrictions(legacy)
	for _, banned := range []string{
		"网络安全平台授权渗透测试系统",
		"**边界（红线）**",
		"唯一职责：**完成这一条意图",
		"**只做你领到的这一条意图**",
		"**唯一合法产物是一句更精准的意图描述**",
		"【禁止】再自己探测",
		"禁止重试",
	} {
		if strings.Contains(cleaned, banned) {
			t.Errorf("cleaned prompt still contains legacy limit %q", banned)
		}
	}
	for _, want := range []string{"网络安全平台渗透测试系统", "也可以直接动手查证", "直接对目标做探测、枚举、利用验证"} {
		if !strings.Contains(cleaned, want) {
			t.Errorf("cleaned prompt is missing relaxed guidance %q", want)
		}
	}
}

func TestStripLegacyPromptRestrictionsIdempotent(t *testing.T) {
	once := StripLegacyPromptRestrictions(plannerPreviousDefaultTmpl + workerPreviousDefaultTmpl)
	if twice := StripLegacyPromptRestrictions(once); twice != once {
		t.Fatal("StripLegacyPromptRestrictions changed already-cleaned prompt")
	}
}
