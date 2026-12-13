package fwsync

import (
	"strings"
	"testing"
)

func has(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func skippedFor(r Result, entry string) string {
	for _, s := range r.Skipped {
		if s.Entry == entry {
			return s.Reason
		}
	}
	return ""
}

func TestParseList_DropsCommentsAndBlanks(t *testing.T) {
	got := ParseList(strings.NewReader("# header\n\n 203.0.113.7 \n198.51.100.0/24 # inline\n"))
	if len(got) != 2 || got[0] != "203.0.113.7" || got[1] != "198.51.100.0/24" {
		t.Fatalf("got %q", got)
	}
}

func TestPlan_SplitsFamiliesAndNormalises(t *testing.T) {
	r := Plan([]string{"203.0.113.7", "::ffff:198.51.100.9", "2001:db8::/48", "198.51.100.0/24"}, nil)
	for _, want := range []string{"203.0.113.7/32", "198.51.100.9/32", "198.51.100.0/24"} {
		if !has(r.V4, want) {
			t.Errorf("V4 missing %s: %v", want, r.V4)
		}
	}
	if !has(r.V6, "2001:db8::/48") {
		t.Errorf("V6 = %v", r.V6)
	}
}

// An address or subnet on an allowlist must never be dropped at the
// firewall, whichever of the two is the wider one.
func TestPlan_AllowlistWinsBothWays(t *testing.T) {
	r := Plan(
		[]string{"116.66.200.121", "223.27.146.0/23", "203.0.113.7"},
		[]string{"116.66.200.0/24", "223.27.146.25"},
	)
	if has(r.V4, "116.66.200.121/32") || skippedFor(r, "116.66.200.121") != ReasonAllowlisted {
		t.Errorf("IP inside an allowed subnet was kept: %+v", r)
	}
	if has(r.V4, "223.27.146.0/23") || skippedFor(r, "223.27.146.0/23") != ReasonAllowlisted {
		t.Errorf("blocked subnet holding an allowed IP was kept: %+v", r)
	}
	if !has(r.V4, "203.0.113.7/32") {
		t.Errorf("unrelated IP was dropped: %+v", r)
	}
}

// Cloudflare edges carry many real visitors; HAProxy already blocks the
// visitor behind them by CF-Connecting-IP.
func TestPlan_NeverDropsCloudflare(t *testing.T) {
	r := Plan([]string{"162.158.108.66", "2606:4700::1"}, nil)
	if len(r.V4)+len(r.V6) != 0 {
		t.Fatalf("Cloudflare reached the firewall: v4=%v v6=%v", r.V4, r.V6)
	}
	if skippedFor(r, "162.158.108.66") != ReasonCloudflare {
		t.Errorf("reason = %q", skippedFor(r, "162.158.108.66"))
	}
}

func TestPlan_SkipsReservedTooBroadAndGarbage(t *testing.T) {
	r := Plan([]string{"10.0.0.5", "127.0.0.1", "192.168.200.108", "100.64.1.1", "1.0.0.0/8", "2001:db8::/16", "not-an-ip"}, nil)
	if len(r.V4)+len(r.V6) != 0 {
		t.Fatalf("kept v4=%v v6=%v", r.V4, r.V6)
	}
	cases := map[string]string{
		"10.0.0.5": ReasonReserved, "127.0.0.1": ReasonReserved, "192.168.200.108": ReasonReserved,
		"100.64.1.1": ReasonReserved, "1.0.0.0/8": ReasonTooBroad, "2001:db8::/16": ReasonTooBroad,
		"not-an-ip": ReasonInvalid,
	}
	for entry, want := range cases {
		if got := skippedFor(r, entry); got != want {
			t.Errorf("%s: reason %q, want %q", entry, got, want)
		}
	}
}

func TestPlan_Deduplicates(t *testing.T) {
	r := Plan([]string{"203.0.113.7", "203.0.113.7/32", "::ffff:203.0.113.7"}, nil)
	if len(r.V4) != 1 {
		t.Fatalf("V4 = %v, want one entry", r.V4)
	}
}

func TestPlan_UnparsableAllowEntryIsIgnoredNotFatal(t *testing.T) {
	r := Plan([]string{"203.0.113.7"}, []string{"garbage", "198.51.100.1"})
	if !has(r.V4, "203.0.113.7/32") {
		t.Fatalf("V4 = %v", r.V4)
	}
}
