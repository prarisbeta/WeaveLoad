package web

import (
	"testing"

	"haproxy-gui/internal/policy"
)

func TestPolicySummaryOf_CountsActiveAndOff(t *testing.T) {
	cfg := policy.Config{
		Modes: map[policy.ActionType]policy.Mode{
			policy.BlockIP:     policy.ModeAuto,
			policy.UnblockIP:   policy.ModeOff,
			policy.DrainServer: policy.ModeShadow,
		},
		MaxPerHour: map[policy.ActionType]int{policy.BlockIP: 50, policy.DrainServer: 3},
	}
	got := policySummaryOf(cfg, []policy.ActionType{policy.BlockIP, policy.UnblockIP, policy.DrainServer})
	if got.Total != 3 || got.Active != 2 || got.Off != 1 {
		t.Fatalf("counts = %+v, want total 3 active 2 off 1", got)
	}
	if len(got.Rows) != 3 || got.Rows[0].Type != policy.BlockIP || got.Rows[0].Max != 50 || !got.Rows[0].Active {
		t.Fatalf("rows = %+v", got.Rows)
	}
	if got.Rows[1].Active {
		t.Errorf("off mode must not be active: %+v", got.Rows[1])
	}
}

func TestPolicySummaryOf_MissingModeCountsAsOff(t *testing.T) {
	got := policySummaryOf(policy.Config{}, []policy.ActionType{policy.BlockIP})
	if got.Active != 0 || got.Off != 1 || got.Rows[0].Mode != policy.ModeOff {
		t.Fatalf("got %+v, want one off row", got)
	}
}
