package blockproof

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

const bareCfg = "frontend http_in\n    bind :80\n    default_backend b\n\nfrontend https_in\n    bind :443\n    default_backend b\n"

var fronts = []string{"http_in", "https_in"}

func installedCfg(t *testing.T) string {
	t.Helper()
	c, _, err := haproxycfg.EnsureBlocklistDeny(bareCfg, fronts)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err = haproxycfg.EnsureProbe(c, fronts)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type memStore map[string]store.BlockProof

func (m memStore) UpsertBlockProof(p store.BlockProof) error { m[p.Target] = p; return nil }
func (m memStore) DeleteBlockProof(target string) error      { delete(m, target); return nil }
func (m memStore) ListBlockProofs() (map[string]store.BlockProof, error) {
	out := map[string]store.BlockProof{}
	for k, v := range m {
		out[k] = v
	}
	return out, nil
}
func (m memStore) KeepBlockProofs(targets []string) error {
	keep := map[string]bool{}
	for _, t := range targets {
		keep[t] = true
	}
	for k := range m {
		if !keep[k] {
			delete(m, k)
		}
	}
	return nil
}

// gateway is a stand-in HAProxy: it refuses the addresses in blocked.
type gateway struct {
	blocked, allowed map[string]bool
	down             bool
	sent             []string // the visitor address of every probe
	perSocket        map[string]int
}

func (g *gateway) send(_ context.Context, socket string, src, cf netip.Addr) (int, error) {
	who := src
	if cf.IsValid() {
		who = cf
	}
	g.sent = append(g.sent, who.String())
	if g.perSocket == nil {
		g.perSocket = map[string]int{}
	}
	g.perSocket[socket]++
	if g.down {
		return 0, errors.New("connection refused")
	}
	if g.blocked[who.String()] && !g.allowed[who.String()] {
		return 403, nil
	}
	return 204, nil
}

func (g *gateway) MatchACL(file, ip string) (bool, error) {
	if strings.Contains(file, "allow") {
		return g.allowed[ip], nil
	}
	return g.blocked[ip], nil
}

type bench struct {
	*Prover
	gw    *gateway
	db    memStore
	clock time.Time
	cfg   string
	list  []string
	lerr  error
}

func newBench(t *testing.T, blocked ...string) *bench {
	b := &bench{gw: &gateway{blocked: map[string]bool{}, allowed: map[string]bool{}}, db: memStore{},
		clock: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), cfg: installedCfg(t), list: blocked}
	for _, ip := range blocked {
		b.gw.blocked[ip] = true
	}
	b.Prover = &Prover{
		Config:  func() (string, error) { return b.cfg, nil },
		Targets: func() ([]string, error) { return b.list, b.lerr },
		ACL:     b.gw, Store: b.db, Frontends: fronts,
		Blocklist: "/maps/blocklist_ip.lst", Allowlist: "/maps/allowlist_ip.lst",
		Send: b.gw.send, Now: func() time.Time { return b.clock },
	}
	return b
}

func (b *bench) one(t *testing.T, target string) store.BlockProof {
	t.Helper()
	p, err := b.TestOne(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (b *bench) round(t *testing.T, limit int) int {
	t.Helper()
	n, err := b.Round(context.Background(), limit)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTestOne_Proven(t *testing.T) {
	b := newBench(t, "1.2.3.4")
	start := b.clock
	if p := b.one(t, "::ffff:1.2.3.4"); p.Target != "1.2.3.4" || p.Status != Proven || p.ProvenSince == nil || !p.ProvenSince.Equal(start) {
		t.Fatalf("first test: %+v", p)
	}
	b.clock = start.Add(10 * time.Minute)
	p := b.one(t, "1.2.3.4")
	if !p.ProvenSince.Equal(start) || !p.CheckedAt.Equal(b.clock) {
		t.Errorf("second test: %+v, want ProvenSince kept and CheckedAt moved", p)
	}
	if b.db["1.2.3.4"].Status != Proven {
		t.Error("result not stored")
	}
}

func TestTestOne_ProvenSince(t *testing.T) {
	cases := []struct {
		name, status string
		spoil        func(*bench)
		kept         bool
	}{
		{"haproxy reloading", Unknown, func(b *bench) { b.gw.down = true }, true},
		{"leak", Leak, func(b *bench) { delete(b.gw.blocked, "1.2.3.4") }, false},
		{"allowlisted", Allowlisted, func(b *bench) { b.gw.allowed["1.2.3.4"] = true }, false},
		{"uninstalled", NotInstalled, func(b *bench) { b.cfg = bareCfg }, false},
	}
	for _, c := range cases {
		b := newBench(t, "1.2.3.4")
		b.one(t, "1.2.3.4")
		c.spoil(b)
		if p := b.one(t, "1.2.3.4"); p.Status != c.status || (p.ProvenSince != nil) != c.kept {
			t.Errorf("%s: %+v, want %s with ProvenSince kept=%v", c.name, p, c.status, c.kept)
		}
	}
}

func TestTestOne_CIDR(t *testing.T) {
	b := newBench(t, "10.1.2.0")
	if p := b.one(t, "10.1.2.0/24"); p.Status != Leak || !strings.Contains(p.Detail, "10.1.2.255") {
		t.Errorf("%+v, want a leak naming the last address", p)
	}
}

func TestTestOne_NoPublicFrontend(t *testing.T) {
	b := newBench(t, "1.2.3.4")
	b.cfg = "global\n"
	if p := b.one(t, "1.2.3.4"); p.Status != Unknown {
		t.Errorf("%+v, want unknown", p)
	}
}

func TestTestOne_ConfigUnreadable(t *testing.T) {
	b := newBench(t, "1.2.3.4")
	b.Config = func() (string, error) { return "", errors.New("denied") }
	if p := b.one(t, "1.2.3.4"); p.Status != Unknown || !strings.Contains(p.Detail, "denied") {
		t.Errorf("%+v, want unknown with the reason", p)
	}
}

func TestTestOne_ControlBlocked(t *testing.T) {
	b := newBench(t, "1.2.3.4", "192.0.2.1")
	if p := b.one(t, "1.2.3.4"); p.Status != Unknown || !strings.Contains(p.Detail, "aturan lain") {
		t.Errorf("%+v, want unknown: everyone is refused", p)
	}
}

func TestRound_InvalidLineDoesNotStop(t *testing.T) {
	b := newBench(t, "1.2.3.4")
	b.list = []string{"abc", "1.2.3.4"}
	b.round(t, 200)
	if p := b.db["abc"]; p.Status != Unknown || !strings.Contains(p.Detail, "bukan alamat IP atau CIDR") {
		t.Errorf("abc: %+v", p)
	}
	if b.db["1.2.3.4"].Status != Proven {
		t.Errorf("1.2.3.4: %+v", b.db["1.2.3.4"])
	}
}

func TestRound_OldestFirst(t *testing.T) {
	b := newBench(t, "1.1.1.1", "2.2.2.2", "3.3.3.3")
	b.db["1.1.1.1"] = store.BlockProof{Target: "1.1.1.1", Status: Proven, CheckedAt: b.clock.Add(-time.Minute)}
	b.db["2.2.2.2"] = store.BlockProof{Target: "2.2.2.2", Status: Proven, CheckedAt: b.clock.Add(-time.Hour)}
	if n := b.round(t, 2); n != 2 {
		t.Errorf("tested %d, want 2", n)
	}
	var fresh []string
	for k, p := range b.db {
		if p.CheckedAt.Equal(b.clock) {
			fresh = append(fresh, k)
		}
	}
	sort.Strings(fresh)
	if strings.Join(fresh, " ") != "2.2.2.2 3.3.3.3" {
		t.Errorf("tested %v, want the never tested and the oldest", fresh)
	}
}

func TestRound_ControlFailsOnce(t *testing.T) {
	b := newBench(t, "1.1.1.1", "2.2.2.2", "3.3.3.3")
	b.gw.down = true
	b.round(t, 200)
	for sock, n := range b.gw.perSocket {
		if n > 2 {
			t.Errorf("%s was tried %d times", sock, n)
		}
	}
	for _, ip := range b.list {
		if b.db[ip].Status != Unknown {
			t.Errorf("%s: %+v", ip, b.db[ip])
		}
	}
}

func TestRound_KeepsRowsWhenBlocklistUnreadable(t *testing.T) {
	b := newBench(t, "1.1.1.1", "2.2.2.2")
	b.round(t, 200)
	b.lerr = errors.New("denied")
	if _, err := b.Round(context.Background(), 200); err == nil || len(b.db) != 2 {
		t.Errorf("err=%v rows=%d, want an error and both rows kept", err, len(b.db))
	}
	b.lerr, b.list = nil, []string{"1.1.1.1"}
	b.round(t, 200)
	if _, left := b.db["2.2.2.2"]; left || len(b.db) != 1 {
		t.Errorf("rows = %+v, want only 1.1.1.1", b.db)
	}
}

func TestRound_CancelledSavesNothing(t *testing.T) {
	b := newBench(t, "1.1.1.1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if n, _ := b.Round(ctx, 200); n != 0 || len(b.db) != 0 {
		t.Errorf("tested %d, rows %+v after cancel", n, b.db)
	}
}
