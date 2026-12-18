package traffic

import "testing"

func TestValidateProxyURL(t *testing.T) {
	ok := []string{
		"http://127.0.0.1:8080",
		"https://proxy.example.com:3128",
		"socks5://10.0.0.1:1080",
		"socks5://user:pass@10.0.0.1:1080",
	}
	for _, raw := range ok {
		if _, err := ValidateProxyURL(raw); err != nil {
			t.Errorf("ValidateProxyURL(%q) unexpected error: %v", raw, err)
		}
	}
	bad := []string{
		"127.0.0.1:8080",         // no scheme
		"ftp://host:21",          // unsupported scheme
		"http://",                // no host
		"socks4://10.0.0.1:1080", // unsupported scheme
	}
	for _, raw := range bad {
		if _, err := ValidateProxyURL(raw); err == nil {
			t.Errorf("ValidateProxyURL(%q) expected error, got nil", raw)
		}
	}
}

func TestSetUpstreamProxyStoreClear(t *testing.T) {
	tr := &Traffic{}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("initial upstream = %v, want nil", got)
	}
	if err := tr.SetUpstreamProxy("socks5://user:pass@10.0.0.1:1080"); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	u := tr.upstream.Load()
	if u == nil || u.Scheme != "socks5" || u.Host != "10.0.0.1:1080" {
		t.Fatalf("stored upstream = %v, want socks5://10.0.0.1:1080", u)
	}
	if pw, _ := u.User.Password(); u.User.Username() != "user" || pw != "pass" {
		t.Fatalf("stored upstream lost credentials: %v", u)
	}
	// Empty clears back to direct.
	if err := tr.SetUpstreamProxy("  "); err != nil {
		t.Fatalf("SetUpstreamProxy(clear): %v", err)
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("after clear upstream = %v, want nil", got)
	}
	// Invalid value is rejected and does not mutate current state.
	if err := tr.SetUpstreamProxy("nope://x"); err == nil {
		t.Fatal("SetUpstreamProxy(invalid) expected error")
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("invalid set mutated upstream to %v, want nil", got)
	}
}

func TestUpstreamProxyPoolRotatesOnWAF(t *testing.T) {
	tr := &Traffic{}
	pool := "http://10.0.0.1:8080, socks5://10.0.0.2:1080, http://10.0.0.3:3128"
	if err := tr.SetUpstreamProxyPool(pool); err != nil {
		t.Fatalf("SetUpstreamProxyPool: %v", err)
	}
	want := []string{"10.0.0.1:8080", "10.0.0.2:1080", "10.0.0.3:3128", "10.0.0.1:8080"}
	for i, host := range want {
		u := tr.upstream.Load()
		if u == nil || u.Host != host {
			t.Fatalf("step %d upstream = %v, want %s", i, u, host)
		}
		tr.rotateUpstreamOnWAF()
	}
	single := &Traffic{}
	if err := single.SetUpstreamProxy("http://10.0.0.9:8080"); err != nil {
		t.Fatal(err)
	}
	single.rotateUpstreamOnWAF()
	if got := single.upstream.Load(); got == nil || got.Host != "10.0.0.9:8080" {
		t.Fatalf("single upstream should not rotate: %v", got)
	}
	if err := single.SetUpstreamProxyPool("nope://bad"); err == nil {
		t.Fatal("invalid proxy pool should be rejected")
	}
	if got := single.upstream.Load(); got == nil || got.Host != "10.0.0.9:8080" {
		t.Fatalf("invalid pool mutated upstream: %v", got)
	}
}

func TestRandomWAFUserAgentChangesIdentity(t *testing.T) {
	for i := 0; i < 30; i++ {
		got := randomWAFUserAgent("curl/8.0")
		if got == "" || got == "curl/8.0" {
			t.Fatalf("rotated UA = %q", got)
		}
		for _, known := range wafUserAgents {
			if got != known {
				continue
			}
			next := randomWAFUserAgent(got)
			if next == got {
				t.Fatalf("randomWAFUserAgent repeated excluded UA %q", got)
			}
		}
	}
}

func TestProxyAddr(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		// Bare :port means "bind all interfaces" — the legacy default. The URL
		// agents consume must still point at loopback so they reach the local proxy.
		{":8788", "http://127.0.0.1:8788"},
		// Explicit loopback — the current default since #129 (open proxy exposure).
		{"127.0.0.1:8788", "http://127.0.0.1:8788"},
		// Explicit all-interface bind is still supported (remote capture via SSH).
		{"0.0.0.0:8788", "http://0.0.0.0:8788"},
	}
	for _, c := range cases {
		got := (&Traffic{addr: c.addr}).ProxyAddr()
		if got != c.want {
			t.Errorf("ProxyAddr(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}
