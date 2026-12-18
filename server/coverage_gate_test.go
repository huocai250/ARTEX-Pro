package server

import (
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestCoverageGateDecision(t *testing.T) {
	cases := []struct {
		name      string
		enabled   bool
		cov       *db.Coverage
		threshold float64
		minAssets int
		attempts  int
		maxRounds int
		wantLow   bool
		wantPct   float64
	}{
		{name: "disabled", enabled: false, cov: &db.Coverage{Denominator: 20, Tested: 2}, threshold: 70, minAssets: 8, maxRounds: 3, wantLow: false},
		{name: "nil coverage", enabled: true, cov: nil, threshold: 70, minAssets: 8, maxRounds: 3, wantLow: false},
		{name: "small surface skipped", enabled: true, cov: &db.Coverage{Denominator: 7, Tested: 0}, threshold: 70, minAssets: 8, maxRounds: 3, wantLow: false},
		{name: "empty surface skipped", enabled: true, cov: &db.Coverage{Denominator: 0, Tested: 0}, threshold: 70, minAssets: 8, maxRounds: 3, wantLow: false},
		{name: "completed surface skipped", enabled: true, cov: &db.Coverage{Denominator: 10, Tested: 10}, threshold: 70, minAssets: 8, maxRounds: 3, wantLow: false},
		{name: "low coverage continues", enabled: true, cov: &db.Coverage{Denominator: 20, Tested: 10}, threshold: 70, minAssets: 8, maxRounds: 3, wantLow: true, wantPct: 50},
		{name: "threshold reached", enabled: true, cov: &db.Coverage{Denominator: 20, Tested: 14}, threshold: 70, minAssets: 8, maxRounds: 3, wantLow: false},
		{name: "attempt budget exhausted", enabled: true, cov: &db.Coverage{Denominator: 20, Tested: 1}, threshold: 70, minAssets: 8, attempts: 3, maxRounds: 3, wantLow: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			low, pct := coverageGateDecision(tc.enabled, tc.cov, tc.threshold, tc.minAssets, tc.attempts, tc.maxRounds)
			if low != tc.wantLow {
				t.Fatalf("low = %v, want %v", low, tc.wantLow)
			}
			if tc.wantLow && pct != tc.wantPct {
				t.Fatalf("pct = %v, want %v", pct, tc.wantPct)
			}
		})
	}
	if !coverageGateExhausted(true, &db.Coverage{Denominator: 20, Tested: 1}, 70, 8, 3, 3) {
		t.Fatal("exhausted low coverage should be reported")
	}
	if coverageGateExhausted(true, &db.Coverage{Denominator: 20, Tested: 1}, 70, 8, 2, 3) {
		t.Fatal("coverage with remaining rounds must keep continuing")
	}
	if coverageGateExhausted(true, &db.Coverage{Denominator: 20, Tested: 14}, 70, 8, 3, 3) {
		t.Fatal("exhausted coverage that reached threshold must not warn")
	}
	if coverageGateExhausted(true, &db.Coverage{Denominator: 20, Tested: 1}, 70, 8, 0, 0) {
		t.Fatal("disabled gate must not warn")
	}
}

func TestCoverageGateConfig(t *testing.T) {
	t.Setenv("ARTEX_COVERAGE_GATE_PCT", "55.5")
	t.Setenv("ARTEX_COVERAGE_GATE_MIN_ASSETS", "4")
	t.Setenv("ARTEX_COVERAGE_GATE_BATCH", "6")
	t.Setenv("ARTEX_COVERAGE_GATE_MAX_ROUNDS", "5")
	pct, minAssets, batch, maxRounds := coverageGateConfig()
	if pct != 55.5 || minAssets != 4 || batch != 6 || maxRounds != 5 {
		t.Fatalf("unexpected config: pct=%v min=%d batch=%d max=%d", pct, minAssets, batch, maxRounds)
	}
}
