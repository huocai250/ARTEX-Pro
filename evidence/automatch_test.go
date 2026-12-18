package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/traffic"
)

func TestAutoMatchExtractors(t *testing.T) {
	text := "复现请求 http://shop.example.test/a/b?x=1 与 /api/login?id=7 ，主机 api.shop.example.test 返回 payload <svg/onload=alert(1)>"
	urls := extractAutoURLs(text)
	if !reflect.DeepEqual(urls, []string{"http://shop.example.test/a/b?x=1"}) {
		t.Fatalf("urls = %#v", urls)
	}
	paths := extractAutoPaths(text)
	foundPath := false
	for _, p := range paths {
		if p == "/api/login?id=7" {
			foundPath = true
		}
	}
	if !foundPath {
		t.Fatalf("paths missing /api/login?id=7: %#v", paths)
	}
	domains := extractAutoDomains(text)
	foundHost := false
	for _, d := range domains {
		if d == "api.shop.example.test" {
			foundHost = true
		}
	}
	if !foundHost {
		t.Fatalf("domains missing api.shop.example.test: %#v", domains)
	}
}

func TestAutoMatchTrafficAndQuoteFixture(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	responseBody := `<html><body>reflection: ARTEX_UNIQUE_MARKER_12345</body></html>`
	const id = "auto-match-proof"
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, time.Now().Unix(), "shop.example.test", "GET", "/api/login?id=7", "https://shop.example.test/api/login?id=7", 200, "text/html; charset=utf-8", 0, len(responseBody), "/api/login"); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, "GET /api/login?id=7 HTTP/1.1\nHost: shop.example.test\n", []byte{}, "HTTP/1.1 200 OK\nContent-Type: text/html\n", []byte(responseBody)); err != nil {
		t.Fatal(err)
	}
	// A second exchange on the same host must not win over the explicitly named URL.
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		"other", time.Now().Add(time.Second).Unix(), "shop.example.test", "GET", "/home", "https://shop.example.test/home", 200, "text/html", 0, 12, "/home"); err != nil {
		t.Fatal(err)
	}
	s := &Store{Traffic: tr, Dir: dir}
	in := db.RecordFindingInput{
		Name: "反射型 XSS", Summary: "q 参数未编码反射",
		Evidence: "请求 GET https://shop.example.test/api/login?id=7 的响应正文包含 ARTEX_UNIQUE_MARKER_12345",
	}
	refs := s.autoMatchRefs(context.Background(), in)
	if len(refs) < 1 || refs[0].TrafficID != id || refs[0].Role != "proof" {
		t.Fatalf("auto refs = %+v, want proof %s", refs, id)
	}
	for _, ref := range refs[1:] {
		if ref.TrafficID == id || ref.Role != "supporting" {
			t.Fatalf("unexpected extra auto ref: %+v", ref)
		}
	}
	sum := sha256.Sum256([]byte(responseBody))
	respHash := hex.EncodeToString(sum[:])
	blobPath := filepath.Join(dir, "blobs", respHash[:2], respHash+".bin")
	if err := os.MkdirAll(filepath.Dir(blobPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, []byte(responseBody), 0o600); err != nil {
		t.Fatal(err)
	}
	prepared := []db.PreparedTrafficEvidence{{
		Ref: refs[0],
		Snapshot: db.TrafficEvidenceSnapshot{
			ID: "snapshot-fixture", SourceTrafficID: id, RespHead: "HTTP/1.1 200 OK\nContent-Type: text/html\n",
			RespHash: respHash, RespLen: int64(len(responseBody)),
		},
	}}
	quotes := s.autoQuotes(context.Background(), in, prepared)
	if len(quotes) != 1 || quotes[0].TrafficID != id || quotes[0].Quote != "ARTEX_UNIQUE_MARKER_12345" {
		t.Fatalf("auto quotes = %+v", quotes)
	}
}
