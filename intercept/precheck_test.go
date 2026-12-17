package intercept

import (
	"context"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestPrecheckHonorsRuleAndTagsSource(t *testing.T) {
	i := &Interceptor{
		pending: newPendingManager(),
		cached: []compiledRule{{InterceptRule: db.InterceptRule{
			ID: 7, Name: "block-auto", Enabled: true, Action: "deny",
			MatchTarget: "tool_input", MatchType: "contains", Pattern: "forbidden", Message: "blocked by rule",
		}}},
	}
	ok, dec := i.Precheck(context.Background(), 0, autoSourceForTest, "WebFetch", []byte(`{"url":"https://x/forbidden"}`))
	if ok {
		t.Fatal("deny rule must block autonomous action")
	}
	if dec.AutoSource != autoSourceForTest || dec.RuleName != "block-auto" || dec.Action != "deny" {
		t.Fatalf("unexpected decision: %+v", dec)
	}
	ok, dec = i.Precheck(context.Background(), 0, autoSourceForTest, "WebFetch", []byte(`{"url":"https://x/ok"}`))
	if !ok || dec.Action != "allow" || dec.AutoSource != autoSourceForTest {
		t.Fatalf("expected fallback allow with source, got ok=%v dec=%+v", ok, dec)
	}
}

func TestAuditForCarriesAutoSource(t *testing.T) {
	a := auditFor(context.Background(), Decision{Action: "allow", AutoSource: autoSourceForTest}, []byte(`{}`), "allowed")
	if a.AutoSource != autoSourceForTest {
		t.Fatalf("auto_source not persisted in audit: %+v", a)
	}
}

const autoSourceForTest = "auto-surface"
