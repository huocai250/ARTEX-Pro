package traffic

import (
	"strings"
	"testing"
	"time"
)

func TestWAFGuardBackoffAndRecovery(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var waits []time.Duration
	g := &WAFGuard{
		hosts: map[string]*hostWAF{}, base: 2 * time.Second, max: 8 * time.Second,
		now: func() time.Time { return now },
		sleep: func(d time.Duration) {
			waits = append(waits, d)
			now = now.Add(d)
		},
		jitter: nil,
	}
	st := g.Observe("Example.COM", 429, "slow down", "text/plain")
	if !st.Blocked || st.Status != "blocked_cooldown" || st.NextDelayMs != 2000 || st.ConsecutiveBlocks != 1 {
		t.Fatalf("first block state = %+v", st)
	}
	g.Wait("example.com")
	g.Wait("example.com")
	if len(waits) != 2 || waits[0] != 2*time.Second || waits[1] != 2*time.Second {
		t.Fatalf("paced waits = %v, want two 2s slots", waits)
	}
	st = g.Observe("example.com", 403, "<html>Attention Required! Cloudflare</html>", "text/html")
	if !st.Blocked || st.NextDelayMs != 4000 || st.ConsecutiveBlocks != 2 {
		t.Fatalf("second block state = %+v", st)
	}
	g.Wait("example.com")
	if len(waits) != 3 || waits[2] != 4*time.Second {
		t.Fatalf("second backoff wait = %v, want 4s", waits)
	}
	for i := 0; i < 4; i++ {
		st = g.Observe("example.com", 503, "网站防火墙拦截", "text/html")
	}
	if st.NextDelayMs != 8000 {
		t.Fatalf("backoff not capped at max: %+v", st)
	}
	before := now
	g.Wait("other.example")
	if len(waits) != 3 || now != before {
		t.Fatalf("unrelated host should not wait: waits=%v", waits)
	}
	st = g.Observe("example.com", 200, "ok", "text/html")
	if st.Blocked || st.ConsecutiveBlocks != 0 || st.Status != "clear" {
		t.Fatalf("success did not clear state: %+v", st)
	}
	states := g.States()
	if len(states) != 1 || states[0].Host != "example.com" {
		t.Fatalf("states = %+v", states)
	}
}

func TestClassifyWAF(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   bool
	}{
		{429, "", true}, {420, "", true}, {403, "Access Denied by ModSecurity", true},
		{403, "normal forbidden page", false}, {406, "Imperva incident ID", true},
		{503, "请求被拦截", true}, {404, "cloudflare", false}, {200, "cloudflare", false},
	} {
		got, reason := classifyWAF(tc.status, tc.body, "text/html")
		if got != tc.want {
			t.Errorf("classifyWAF(%d,%q) = %v (%s), want %v", tc.status, tc.body, got, reason, tc.want)
		}
		if got && strings.TrimSpace(reason) == "" {
			t.Errorf("blocked response missing reason")
		}
	}
}
