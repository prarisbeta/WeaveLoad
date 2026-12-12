package web

import (
	"testing"

	"haproxy-gui/internal/store"
)

func TestTopWAFRules_CountsAndOrders(t *testing.T) {
	evs := []store.SecurityEvent{
		{Count: 3, Evidence: map[string]any{"rule_ids": []any{float64(942100), float64(941100)}}},
		{Count: 2, Evidence: map[string]any{"rule_ids": []int{942100}}},
	}
	got := topWAFRules(evs, 10)
	if len(got) != 2 || got[0].RuleID != 942100 || got[0].Hits != 5 || got[1].Hits != 3 {
		t.Fatalf("unexpected ranking: %+v", got)
	}
	if lim := topWAFRules(evs, 1); len(lim) != 1 {
		t.Fatalf("limit not applied: %+v", lim)
	}
}

func TestWAFOutcome(t *testing.T) {
	if wafOutcome("waf_block") != "blocked" || wafOutcome("waf_anomaly") != "detected" {
		t.Fatal("outcome mapping wrong")
	}
}
