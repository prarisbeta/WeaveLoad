package policy

import (
	"strings"
	"testing"
)

// An IP an operator put on the HAProxy allowlist is never blocked, in any
// mode, and the refusal says why.
func TestAllowlistedIPIsNeverBlocked(t *testing.T) {
	for _, mode := range []Mode{ModePropose, ModeAuto} {
		h := newHarness(t, mode)
		h.e.Allowlisted = func(ip string) bool { return ip == "9.9.9.9" }
		rec, d, _ := h.e.Submit(Action{Type: BlockIP, Target: "9.9.9.9", Source: "auto:test"})
		if d.Allowed || len(h.x.blocked) != 0 || rec.ID != 0 {
			t.Errorf("%s: allowlisted IP accepted: rec=%+v d=%+v", mode, rec, d)
		}
		if !strings.Contains(strings.Join(d.Reasons, " "), "allowlist") {
			t.Errorf("%s: refusal does not name the allowlist: %v", mode, d.Reasons)
		}
		if _, d, _ := h.e.Submit(Action{Type: BlockIP, Target: "8.8.4.4", Source: "auto:test"}); !d.Allowed {
			t.Errorf("%s: an IP not on the allowlist was refused: %+v", mode, d)
		}
	}
}

func TestAllowlistIgnoresIPv4MappedForm(t *testing.T) {
	h := newHarness(t, ModeAuto)
	h.e.Allowlisted = func(ip string) bool { return ip == "9.9.9.9" }
	if _, d, _ := h.e.Submit(Action{Type: BlockIP, Target: "::ffff:9.9.9.9"}); d.Allowed {
		t.Error("the IPv4-mapped form of an allowlisted IP was accepted")
	}
}
