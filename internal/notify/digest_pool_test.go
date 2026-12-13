package notify

import (
	"strings"
	"testing"
)

func TestDigest_ShowsThePool(t *testing.T) {
	out := Digest("gw", []Notice{{
		Severity: "critical", Title: "threat_intel 95.137.214.235", Frontend: "https_in", Pool: "https_platinum", Kind: "threat_intel",
	}}, 0)
	if !strings.Contains(out, "frontend https_in") || !strings.Contains(out, "pool https_platinum") {
		t.Errorf("notice must name the frontend and the pool:\n%s", out)
	}
}

func TestDigest_NoPoolWordWhenUnknown(t *testing.T) {
	out := Digest("gw", []Notice{{Severity: "high", Title: "x", Frontend: "https_in"}}, 0)
	if strings.Contains(out, "pool") {
		t.Errorf("no pool known, none should be printed:\n%s", out)
	}
}
