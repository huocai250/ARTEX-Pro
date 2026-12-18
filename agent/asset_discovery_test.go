package agent

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

func discoveryMap(assets []discoveredAsset) map[string]discoveredAsset {
	out := make(map[string]discoveredAsset, len(assets))
	for _, asset := range assets {
		out[asset.Kind+":"+asset.Host] = asset
	}
	return out
}

func TestExtractDiscoveredAssetsStructuredHTTPAndCertificate(t *testing.T) {
	text := "HTTP/1.1 200 OK\r\n" +
		"Host: portal.target-acme.com\r\n" +
		"Location: https://redirect.target-acme.com/landing\r\n" +
		"Content-Security-Policy: default-src 'self'; script-src https://*.cdn.target-acme.com 'nonce-abc'\r\n" +
		"Report-To: {\"group\":\"default\",\"endpoints\":[{\"url\":\"https://report.target-acme.com/collect\"}]}\r\n" +
		"Server: nginx\r\n" +
		"DNS:\r\n" +
		"portal.target-acme.com. IN CNAME edge.target-acme.com.\r\n" +
		"IN A 203.0.113.10\r\n" +
		"subject=CN = cert.target-acme.com\r\n" +
		"X509v3 Subject Alternative Name:\r\n" +
		"    DNS:san.target-acme.com, DNS:*.wild.target-acme.com\r\n"
	got := discoveryMap(extractDiscoveredAssets(text))
	for _, want := range []string{
		"domain:portal.target-acme.com", "domain:redirect.target-acme.com",
		"domain:cdn.target-acme.com", "domain:report.target-acme.com",
		"domain:edge.target-acme.com", "domain:cert.target-acme.com",
		"domain:san.target-acme.com", "ip:203.0.113.10",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s in %+v", want, got)
		}
	}
	if got["domain:portal.target-acme.com"].Root != "target-acme.com" {
		t.Errorf("unexpected root domain: %+v", got["domain:portal.target-acme.com"])
	}
	evidence := strings.Join(got["domain:cdn.target-acme.com"].Evidence, ",")
	if !strings.Contains(evidence, "content-security-policy") {
		t.Errorf("missing CSP evidence: %q", evidence)
	}
}

func TestExtractDiscoveredAssetsOnlyFromStructuredJSONAndHTML(t *testing.T) {
	jsonText := `{"url":"https://api.target-acme.com/v1","headers":{"Host":"edge.target-acme.com","Location":"https://next.target-acme.com/x","Report-To":"{\"endpoints\":[{\"url\":\"https://report.target-acme.com/\"}]}"},"items":[{"attachment":{"url":"https://cdn.target-acme.com/file"},"header":{"Location":"https://hdr.target-acme.com/next"}}],"dns":"resolver.internal-noise.com","error":"connect to db.internal-noise.com failed"}`
	got := discoveryMap(extractDiscoveredAssets(jsonText))
	for _, want := range []string{
		"domain:api.target-acme.com", "domain:edge.target-acme.com",
		"domain:next.target-acme.com", "domain:report.target-acme.com",
		"domain:cdn.target-acme.com", "domain:hdr.target-acme.com",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing JSON structured host %s in %+v", want, got)
		}
	}
	for _, unwanted := range []string{"internal-noise.com", "resolver.internal-noise.com", "db.internal-noise.com"} {
		if _, ok := got["domain:"+unwanted]; ok {
			t.Errorf("JSON text field was parsed as host: %s", unwanted)
		}
	}

	htmlText := `<!doctype html><html><head><script src="https://assets.target-acme.com/app.js"></script><script>const inline = "https://inline-noise.target-acme.net/api";</script></head><body><a href="https://docs.target-acme.org/start">docs</a><img src="/relative.png"><a href="mailto:ops@target-acme.org">mail</a></body></html>`
	got = discoveryMap(extractDiscoveredAssets(htmlText))
	for _, want := range []string{"domain:assets.target-acme.com", "domain:docs.target-acme.org"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing HTML attribute host %s in %+v", want, got)
		}
	}
	if _, ok := got["domain:inline-noise.target-acme.net"]; ok {
		t.Error("inline JavaScript body must not be scanned for domains")
	}
}

func TestExtractDiscoveredAssetsRejectsTextAndInvalidCandidates(t *testing.T) {
	noise := "function load() { fetch('https://dynclicks.target-acme.com/a.js'); }\n" +
		"const dynclicks = 'dynclicks.js'; item.attachment.url;\n" +
		"NODE_EXTRA_CA_CERTS=/root/.mitmproxy/mitmproxy-ca-cert.pem\n" +
		"e.g. this is an example; v1.2.3; report.pdf; /etc/passwd\n" +
		"error: connect to db.target-acme.com failed while reading content.js\n"
	if got := extractDiscoveredAssets(noise); len(got) != 0 {
		t.Fatalf("plain text/code produced domains: %+v", got)
	}
	jsObject := "const config = {\n  Host: \"api.target-acme.com\"\n  Location: \"https://redirect.target-acme.com/\"\n}\n"
	if got := extractDiscoveredAssets(jsObject); len(got) != 0 {
		t.Fatalf("JavaScript object fields were parsed as HTTP headers: %+v", got)
	}

	hosts := []string{
		"e.g", "report.pem", "v1.2.3", "http://bad.target-acme.com/x", "bad_label.target-acme.com",
		"content", "open", "send", "getelementbyid", "length", "href", "-bad.target-acme.com",
		"bad-.target-acme.com", "too..many.target-acme.com", "127.0.0.1", "localhost",
		"target-acme.com:badport", "*.wild.target-acme.com", "a.b_c.target-acme.com",
	}
	var b strings.Builder
	for _, host := range hosts {
		b.WriteString("Host: " + host + "\n")
	}
	if got := extractDiscoveredAssets(b.String()); len(got) != 0 {
		t.Fatalf("invalid host-header candidates passed validation: %+v", got)
	}
}

func TestClassifyDiscoveredAssetRespectsExplicitScopeBeforePublicInfra(t *testing.T) {
	scoped := []db.TaskScope{
		{Kind: "root_domain", Domain: "target-acme.com", Source: "manual"},
		{Kind: "ip", Net: "10.20.30.0/24", Source: "manual"},
	}
	inScope := []discoveredAsset{
		{Kind: "domain", Host: "www.target-acme.com", Root: "target-acme.com"},
		{Kind: "ip", Host: "10.20.30.40"},
	}
	for _, asset := range inScope {
		if got := classifyDiscoveredAsset(asset, scoped); got != "in_scope" {
			t.Errorf("classify(%s)=%s, want in_scope", asset.Host, got)
		}
	}
	baidu := discoveredAsset{Kind: "domain", Host: "map.baidu.com", Root: "baidu.com"}
	if got := classifyDiscoveredAsset(baidu, scoped); got != "external" {
		t.Errorf("public infrastructure without explicit scope = %s, want external", got)
	}
	explicitPublic := []db.TaskScope{{Kind: "root_domain", Domain: "baidu.com", Source: "manual"}}
	if got := classifyDiscoveredAsset(baidu, explicitPublic); got != "in_scope" {
		t.Errorf("explicitly scoped public infrastructure = %s, want in_scope", got)
	}
	partner := discoveredAsset{Kind: "domain", Host: "api.partner-acme.net", Root: "partner-acme.net"}
	if got := classifyDiscoveredAsset(partner, scoped); got != "cross_root" {
		t.Errorf("cross-root candidate = %s, want cross_root", got)
	}
}

func TestAssetDiscoveryCapsDirectAssetsPerOutput(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer d.Close()
	task, err := d.CreateTask("asset discovery threshold", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		rows, queryErr := d.Query(`SELECT id FROM assets WHERE $1 = ANY(task_ids)`, task.ID)
		if queryErr == nil {
			var ids []int64
			for rows.Next() {
				var id int64
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			rows.Close()
			if len(ids) > 0 {
				_, _ = d.Assets().DeleteByIDs(ids)
			}
		}
		_ = d.DeleteTask(task.ID)
	})
	root := fmt.Sprintf("discovery-limit-%d.com", time.Now().UnixNano())
	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "root_domain", root, "test target", "manual"); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{as: as, taskID: task.ID}
	discovery := &assetDiscovery{ts: ts, seen: map[string]bool{}}

	var noisy strings.Builder
	for i := 0; i < maxDirectAssetsPerOutput+1; i++ {
		fmt.Fprintf(&noisy, "Host: h%02d.%s\n", i, root)
	}
	discovery.observe("httpx", noisy.String(), "step-many", "traffic-many")
	var directAssets, pendingCandidates int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE $1 = ANY(task_ids)`, task.ID).Scan(&directAssets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM asset_candidates WHERE task_id=$1 AND status='pending' AND relation='in_scope'`, task.ID).Scan(&pendingCandidates); err != nil {
		t.Fatal(err)
	}
	if directAssets != 0 || pendingCandidates != maxDirectAssetsPerOutput+1 {
		t.Fatalf("overflow output created directAssets=%d pending=%d, want 0/%d", directAssets, pendingCandidates, maxDirectAssetsPerOutput+1)
	}

	var small strings.Builder
	// Repeat the previously seen overflow hosts so only the two new hosts
	// count toward the per-output threshold.
	small.WriteString(noisy.String())
	for i := 0; i < 2; i++ {
		fmt.Fprintf(&small, "Host: ok%02d.%s\n", i, root)
	}
	discovery.observe("httpx", small.String(), "step-few", "traffic-few")
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE $1 = ANY(task_ids)`, task.ID).Scan(&directAssets); err != nil {
		t.Fatal(err)
	}
	if directAssets != 2 {
		t.Fatalf("small output created %d direct assets, want 2", directAssets)
	}
	manyRollback, err := as.RollbackTaskAssets(task.ID, "auto_extract", "step-many", "traffic-many")
	if err != nil {
		t.Fatal(err)
	}
	if manyRollback.CandidatesDeleted != maxDirectAssetsPerOutput+1 {
		t.Fatalf("overflow rollback candidate count=%d, want %d", manyRollback.CandidatesDeleted, maxDirectAssetsPerOutput+1)
	}
	fewRollback, err := as.RollbackTaskAssets(task.ID, "auto_extract", "step-few", "traffic-few")
	if err != nil {
		t.Fatal(err)
	}
	if fewRollback.Detached != 2 || fewRollback.Deleted != 2 || fewRollback.ScopesDeleted != 2 {
		t.Fatalf("small output rollback=%+v, want detached/deleted/scopes 2/2/2", fewRollback)
	}
}
