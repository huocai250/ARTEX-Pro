package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestParseAutoAdviceBoundsAndTreatsTextAsPlain(t *testing.T) {
	advice := parseAutoAdvice("```json\n[\"h1\",\"h2\",\"h3\",\"h4\",\"h5\"]\n```")
	if len(advice) != 4 || advice[0] != "h1" || advice[3] != "h4" {
		t.Fatalf("unexpected advice: %#v", advice)
	}
	if got := parseAutoAdvice("- first\n- second"); len(got) != 2 || got[0] != "first" {
		t.Fatalf("fallback parse failed: %#v", got)
	}
}

func TestAutoSurfaceBlockedByPrecheckMakesNoRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	p := NewPlanner(nil, "", "", nil, 0, 0)
	p.SetAutoPrecheck(func(context.Context, int64, string, string, []byte) (bool, string) {
		return false, "denied"
	})
	note := p.runAutoSurface(context.Background(), 1, []*db.Asset{{URL: srv.URL}}, func(string, string, string) {})
	if hits.Load() != 0 {
		t.Fatalf("blocked auto-surface still hit target %d times", hits.Load())
	}
	if note == "" {
		t.Fatal("expected skip note")
	}
}

func TestAutoSurfaceIsBoundedGetWithoutRedirect(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/followed", http.StatusFound)
			return
		}
		w.Write([]byte("<html>hello</html>"))
	}))
	defer srv.Close()
	var sources []string
	p := NewPlanner(nil, "", "", nil, 0, 0)
	p.SetAutoPrecheck(func(_ context.Context, _ int64, source, _ string, _ []byte) (bool, string) {
		sources = append(sources, source)
		return true, ""
	})
	note := p.runAutoSurface(context.Background(), 1, []*db.Asset{{URL: srv.URL + "/redirect"}}, func(string, string, string) {})
	if hits.Load() != 1 {
		t.Fatalf("redirect should not be followed; hits=%d note=%s", hits.Load(), note)
	}
	if len(sources) != 1 || sources[0] != autoSourceSurface {
		t.Fatalf("precheck source not tagged: %#v", sources)
	}
}
