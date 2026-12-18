package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildWAFPayloadVariants(t *testing.T) {
	payload := `<script>alert("XSS")</script> ' UNION SELECT 1`
	variants := buildWAFPayloadVariants(payload, "json", 40)
	if len(variants) < 10 {
		t.Fatalf("expected at least 10 variants, got %d", len(variants))
	}
	seen := map[string]bool{}
	names := map[string]bool{}
	for _, v := range variants {
		if v.Payload == "" || v.Name == "" {
			t.Fatalf("empty variant: %+v", v)
		}
		if seen[v.Payload] {
			t.Fatalf("duplicate payload: %q", v.Payload)
		}
		seen[v.Payload] = true
		names[v.Name] = true
	}
	for _, name := range []string{"original", "url_encode", "url_encode_double", "html_hex_entities", "json_unicode_escape", "sql_inline_comments"} {
		if !names[name] {
			t.Errorf("missing variant %q", name)
		}
	}
	limited := buildWAFPayloadVariants(payload, "", 3)
	if len(limited) != 3 {
		t.Fatalf("max limit ignored: got %d", len(limited))
	}
	if got := buildWAFPayloadVariants("   ", "", 12); len(got) != 0 {
		t.Fatalf("blank payload produced variants: %+v", got)
	}
}

func TestExtractDiscoveredAssets(t *testing.T) {
	text := "\x1b[32mGET\x1b[0m https://Shop.Acme.CN/api?id=1, api.acme.cn:8443 and http://10.20.30.40:8080/admin\n" +
		"see main.go, config.json, https://github.com/acme/project and https://cdn.acme.cn/app.js\n" +
		"loopback http://127.0.0.1:9000 ignored; fileish report.pdf; email ops@mail.acme.cn"
	got := extractDiscoveredAssets(text)
	seen := map[string]bool{}
	for _, a := range got {
		seen[a.Kind+":"+a.Host] = true
	}
	for _, want := range []string{"domain:shop.acme.cn", "domain:api.acme.cn", "domain:cdn.acme.cn", "domain:mail.acme.cn", "ip:10.20.30.40"} {
		if !seen[want] {
			t.Errorf("missing discovered asset %s in %+v", want, got)
		}
	}
	for _, unwanted := range []string{"github.com", "127.0.0.1", "main.go", "config.json", "report.pdf"} {
		for _, a := range got {
			if a.Host == unwanted {
				t.Errorf("noise asset %s was discovered", unwanted)
			}
		}
	}
	if got := extractDiscoveredAssets("nothing useful here"); len(got) != 0 {
		t.Fatalf("unexpected assets: %+v", got)
	}
}

func TestFindingFollowupSuggestions(t *testing.T) {
	xss := findingFollowupSuggestions(42, "XSS", "反射型 XSS", "script reflected", "high")
	if len(xss) != 2 || !strings.Contains(xss[0], "browser_xss_verify") || !strings.Contains(xss[1], "waf_payload_variants") {
		t.Fatalf("unexpected XSS follow-ups: %+v", xss)
	}
	high := findingFollowupSuggestions(7, "SQL Injection", "login", "UNION based", "critical")
	if len(high) != 2 || !strings.Contains(high[1], "waf_payload_variants") {
		t.Fatalf("unexpected high-risk follow-ups: %+v", high)
	}
	low := findingFollowupSuggestions(8, "Info Disclosure", "banner", "server header", "low")
	if len(low) != 1 || !strings.Contains(low[0], "漏洞 #8") {
		t.Fatalf("unexpected low-risk follow-ups: %+v", low)
	}
}

func TestBrowserXSSVerifyLocalFixture(t *testing.T) {
	exe := findHeadlessBrowser()
	if exe == "" {
		t.Skip("当前环境未找到 Chromium/Chrome/Edge")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>ARTEX XSS fixture</title></head><body><div id="probe">fixture page</div><script>window.__artexXss=true; alert('ARTEX_XSS_FIXTURE');</script></body></html>`)
	}))
	defer server.Close()
	result, err := verifyBrowserXSS(context.Background(), exe, browserXSSInput{URL: server.URL, WaitMs: 800, TimeoutSeconds: 15})
	if err != nil {
		t.Fatalf("verifyBrowserXSS returned error: %v", err)
	}
	if !result.Executed {
		t.Fatalf("expected browser execution detection, got %+v", result)
	}
	if len(result.HookEvents) == 0 && len(result.Dialogs) == 0 {
		t.Fatalf("expected dialog/hook evidence, got %+v", result)
	}
	if !result.Markers["__artexXss"] {
		t.Fatalf("expected __artexXss marker, got %+v", result.Markers)
	}
	if result.Title != "ARTEX XSS fixture" {
		t.Fatalf("unexpected title %q", result.Title)
	}
	found := false
	for _, req := range result.Requests {
		if strings.HasPrefix(req, server.URL) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected fixture request in %+v", result.Requests)
	}
}

func TestBrowserXSSVerifyDetectsVerifyJSOnly(t *testing.T) {
	exe := findHeadlessBrowser()
	if exe == "" {
		t.Skip("当前环境未找到 Chromium/Chrome/Edge")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>DOM marker</title></head><body><div id="xss">ARTEX_MARKER_123</div></body></html>`)
	}))
	defer server.Close()
	result, err := verifyBrowserXSS(context.Background(), exe, browserXSSInput{
		URL: server.URL, WaitMs: 300, TimeoutSeconds: 15,
		VerifyJS: `document.getElementById('xss').innerText.includes('ARTEX_MARKER_123')`,
	})
	if err != nil {
		t.Fatalf("verifyBrowserXSS returned error: %v", err)
	}
	if !result.Executed || result.VerifyJSTruthy == nil || !*result.VerifyJSTruthy {
		t.Fatalf("expected verify_js execution, got %+v", result)
	}
	if !strings.Contains(strings.Join(result.Reasons, ","), "verify_js") {
		t.Fatalf("expected verify_js reason, got %+v", result.Reasons)
	}
}
