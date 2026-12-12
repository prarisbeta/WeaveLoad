package cluster

import (
	"fmt"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func fill(a *Aggregator, n int, mk func(i int) Member) {
	for i := 0; i < n; i++ {
		a.Add(mk(i))
	}
}

func byFP(i int) Member {
	return Member{IP: fmt.Sprintf("10.%d.%d.1", i/200, i%200), Fingerprint: "fp1", Frontend: "https_in", Host: "a.id", At: t0}
}

func find(gs []Group, key string) (Group, bool) {
	for _, g := range gs {
		if g.Key == key {
			return g, true
		}
	}
	return Group{}, false
}

func TestGroups_ThresholdByFingerprint(t *testing.T) {
	a := New(DefaultConfig())
	fill(a, 19, byFP)
	if _, ok := find(a.Groups(t0), "fp:fp1"); ok {
		t.Fatal("19 IPs must not form a group")
	}
	a.Add(byFP(19))
	g, ok := find(a.Groups(t0), "fp:fp1")
	if !ok || g.Total != 20 || g.Kind != "fp" || !g.Blockable {
		t.Fatalf("group = %+v ok=%v", g, ok)
	}
	if len(g.Frontends) != 1 || g.Frontends[0] != "https_in" || len(g.Hosts) != 1 || g.Hosts[0] != "a.id" {
		t.Errorf("frontends=%v hosts=%v", g.Frontends, g.Hosts)
	}
}

func TestGroups_WindowExpiry(t *testing.T) {
	a := New(DefaultConfig())
	fill(a, 20, byFP)
	if _, ok := find(a.Groups(t0.Add(4*time.Minute)), "fp:fp1"); !ok {
		t.Error("members inside the window must count")
	}
	if _, ok := find(a.Groups(t0.Add(6*time.Minute)), "fp:fp1"); ok {
		t.Error("members older than the window must not count")
	}
}

func TestGroups_SameIPCountedOnce(t *testing.T) {
	a := New(DefaultConfig())
	for i := 0; i < 50; i++ {
		a.Add(Member{IP: "10.0.0.1", Fingerprint: "fp1", At: t0})
	}
	if _, ok := find(a.Groups(t0), "fp:fp1"); ok {
		t.Error("one IP repeated must not form a group")
	}
}

func TestGroups_CriticalAt100OrCTI(t *testing.T) {
	a := New(DefaultConfig())
	fill(a, 100, byFP)
	if g, _ := find(a.Groups(t0), "fp:fp1"); !g.Critical {
		t.Error("100 members must be critical")
	}
	b := New(DefaultConfig())
	fill(b, 20, func(i int) Member { m := byFP(i); m.CTICritical = i == 3; return m })
	if g, _ := find(b.Groups(t0), "fp:fp1"); !g.Critical {
		t.Error("a CTI-critical member must make the group critical")
	}
	c := New(DefaultConfig())
	fill(c, 20, byFP)
	if g, _ := find(c.Groups(t0), "fp:fp1"); g.Critical {
		t.Error("20 plain members must not be critical")
	}
}

func TestGroups_NetKeyIPv4Slash24AndIPv6Slash48(t *testing.T) {
	a := New(DefaultConfig())
	fill(a, 20, func(i int) Member { return Member{IP: fmt.Sprintf("203.0.113.%d", i+1), At: t0} })
	fill(a, 20, func(i int) Member { return Member{IP: fmt.Sprintf("2001:db8:1:%x::1", i), At: t0} })
	g, ok := find(a.Groups(t0), "net:203.0.113.0/24")
	if !ok || !g.Blockable || g.Kind != "net" {
		t.Errorf("v4 net group = %+v ok=%v", g, ok)
	}
	if _, ok := find(a.Groups(t0), "net:2001:db8:1::/48"); !ok {
		t.Error("v6 /48 group missing")
	}
}

func TestGroups_ASNReportedButNeverBlockable(t *testing.T) {
	a := New(DefaultConfig())
	fill(a, 20, func(i int) Member { m := byFP(i); m.Fingerprint = ""; m.ASN = 64500; m.ASOrg = "Contoso"; return m })
	g, ok := find(a.Groups(t0), "asn:64500")
	if !ok || g.Blockable || g.ASOrg != "Contoso" {
		t.Errorf("asn group = %+v ok=%v", g, ok)
	}
}

func TestGroups_MembersCappedButTotalKept(t *testing.T) {
	cfg := DefaultConfig()
	a := New(cfg)
	fill(a, 250, byFP)
	g, _ := find(a.Groups(t0), "fp:fp1")
	if g.Total != 250 || len(g.Members) != cfg.MaxListed || cfg.MaxListed != 200 {
		t.Errorf("total=%d listed=%d", g.Total, len(g.Members))
	}
}

func TestGroups_EmptyFingerprintAndASNSkipThoseKeys(t *testing.T) {
	a := New(DefaultConfig())
	fill(a, 25, func(i int) Member { return Member{IP: fmt.Sprintf("10.1.%d.1", i), At: t0} })
	for _, g := range a.Groups(t0) {
		if g.Kind == "fp" || g.Kind == "asn" {
			t.Errorf("unexpected group %+v", g)
		}
	}
}

func TestGroups_InvalidIPIgnored(t *testing.T) {
	a := New(DefaultConfig())
	fill(a, 30, func(i int) Member { return Member{IP: "not-an-ip", Fingerprint: "x", At: t0} })
	if len(a.Groups(t0)) != 0 {
		t.Error("invalid IPs must be ignored")
	}
}

func TestGroups_SortedLargestFirst(t *testing.T) {
	a := New(DefaultConfig())
	fill(a, 30, byFP)
	fill(a, 20, func(i int) Member { m := byFP(i + 100); m.Fingerprint = "fp2"; return m })
	gs := a.Groups(t0)
	if len(gs) < 2 || gs[0].Total < gs[1].Total {
		t.Errorf("not sorted: %+v", gs)
	}
}
