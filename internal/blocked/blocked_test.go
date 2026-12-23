package blocked

import (
	"errors"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

type fakePolicy struct{ acts []store.PolicyAction }

func (f fakePolicy) ListPolicyActions(string, int) ([]store.PolicyAction, error) { return f.acts, nil }

type fakeEvents struct {
	byRule map[string][]store.SecurityEvent
}

func (f fakeEvents) ListSecurityEvents(q store.SecurityFilter) ([]store.SecurityEvent, int, error) {
	evs := f.byRule[q.Rule]
	return evs, len(evs), nil
}

type fakeBlocklist struct{ lines []string }

func (f fakeBlocklist) Lines() ([]string, error) { return f.lines, nil }

type fakeWAF struct{ on bool }

func (f fakeWAF) Blocking() bool { return f.on }

var now = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func TestCollect_MergesSourcesOneRowPerTarget(t *testing.T) {
	deps := Deps{
		Policy:    fakePolicy{acts: []store.PolicyAction{{Type: "block_ip", Target: "198.51.100.7", Status: "executed", EventID: 3, CreatedAt: now.Add(-time.Hour), ExpiresAt: ptr(now.Add(time.Hour)), Reason: "trap"}}},
		Blocklist: fakeBlocklist{lines: []string{"198.51.100.7", "# comment", "", "203.0.113.4"}},
		Events: fakeEvents{byRule: map[string][]store.SecurityEvent{
			SourceTrap: {{Rule: SourceTrap, SubjectType: "ip", Subject: "198.51.100.7", Count: 2, LastSeen: now, Evidence: map[string]any{"frontend": "fe_web"}}},
		}},
	}
	got := Collect(deps, Query{}, now)
	if len(got) != 2 {
		t.Fatalf("got %d rows, want 2 (one per target): %+v", len(got), got)
	}
	var row Entry
	for _, e := range got {
		if e.Target == "198.51.100.7" {
			row = e
		}
	}
	if len(row.Sources) != 3 || row.Denied != 2 || row.Frontend != "fe_web" || !row.Enforced {
		t.Errorf("merged row = %+v", row)
	}
}

func TestCollect_WAFDetectOnlyNotEnforced(t *testing.T) {
	ev := store.SecurityEvent{Rule: SourceWAF, SubjectType: "ip", Subject: "192.0.2.9", LastSeen: now}
	deps := Deps{Events: fakeEvents{byRule: map[string][]store.SecurityEvent{SourceWAF: {ev}}}, WAF: fakeWAF{on: false}}
	got := Collect(deps, Query{}, now)
	if len(got) != 1 || got[0].Enforced {
		t.Fatalf("WAF deny not installed must not read as enforced: %+v", got)
	}
	deps.WAF = fakeWAF{on: true}
	if got := Collect(deps, Query{}, now); !got[0].Enforced {
		t.Errorf("WAF deny installed must read as enforced")
	}
}

func TestCollect_SourceFilter(t *testing.T) {
	deps := Deps{Blocklist: fakeBlocklist{lines: []string{"203.0.113.4"}}, Events: fakeEvents{byRule: map[string][]store.SecurityEvent{
		SourceCrawler: {{Rule: SourceCrawler, SubjectType: "ip", Subject: "192.0.2.7", LastSeen: now}},
	}}}
	got := Collect(deps, Query{Source: SourceCrawler}, now)
	if len(got) != 1 || got[0].Target != "192.0.2.7" {
		t.Errorf("source filter = %+v", got)
	}
}

func TestCollect_ClusterMembersAreRefusedOneByOne(t *testing.T) {
	ev := store.SecurityEvent{Rule: SourceCluster, SubjectType: "cluster", Subject: "net:203.0.113.0/24", LastSeen: now,
		Evidence: map[string]any{"members": []any{"203.0.113.1", "203.0.113.2"}, "frontends": []any{"fe_web"}}}
	got := Collect(Deps{Events: fakeEvents{byRule: map[string][]store.SecurityEvent{SourceCluster: {ev}}}}, Query{}, now)
	if len(got) != 2 || got[0].Frontend != "fe_web" {
		t.Errorf("cluster rows = %+v", got)
	}
}

func TestCollect_NilSourcesAreSkipped(t *testing.T) {
	if got := Collect(Deps{}, Query{}, now); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
	_ = errors.New // keep errors imported for future error-path fakes
}

func ptr(t time.Time) *time.Time { return &t }

type fakeProofs map[string]store.BlockProof

func (f fakeProofs) ListBlockProofs() (map[string]store.BlockProof, error) { return f, nil }

func TestCollect_ProofDecidesEnforced(t *testing.T) {
	block := func(ip string) store.PolicyAction {
		return store.PolicyAction{Type: "block_ip", Target: ip, Status: "executed", CreatedAt: now, ExpiresAt: ptr(now.Add(time.Hour))}
	}
	deps := Deps{
		Blocklist: fakeBlocklist{lines: []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "10.1.2.3/24"}},
		Policy:    fakePolicy{acts: []store.PolicyAction{block("::ffff:1.2.3.4")}},
		Events: fakeEvents{byRule: map[string][]store.SecurityEvent{
			SourceWAF: {{Rule: SourceWAF, SubjectType: "ip", Subject: "8.8.8.8", LastSeen: now},
				{Rule: SourceWAF, SubjectType: "ip", Subject: "2.2.2.2", LastSeen: now}}, // listed and leaking, WAF on
			SourceTrap: {{Rule: SourceTrap, SubjectType: "ip", Subject: "9.9.9.9", LastSeen: now}},
		}},
		WAF: fakeWAF{on: true},
		Proofs: fakeProofs{
			"1.1.1.1":     {Status: "proven", CheckedAt: now},
			"2.2.2.2":     {Status: "leak", Detail: "https_in: lolos", CheckedAt: now},
			"1.2.3.4":     {Status: "proven", CheckedAt: now},
			"10.1.2.0/24": {Status: "proven", CheckedAt: now},
			"9.9.9.9":     {Status: "proven", CheckedAt: now}, // stale: no longer on the blocklist
		},
	}
	want := map[string]struct {
		enforced bool
		status   string
	}{
		"1.1.1.1": {true, "proven"}, "2.2.2.2": {false, "leak"}, "3.3.3.3": {false, ""},
		"::ffff:1.2.3.4": {true, "proven"}, "10.1.2.3/24": {true, "proven"},
		"8.8.8.8": {true, ""}, "9.9.9.9": {false, ""},
	}
	got := Collect(deps, Query{}, now)
	if len(got) != len(want) {
		t.Fatalf("got %d rows, want %d", len(got), len(want))
	}
	for _, e := range got {
		w := want[e.Target]
		if e.Enforced != w.enforced || e.ProofStatus != w.status || (e.ProofCheckedAt != nil) != (w.status != "") {
			t.Errorf("%s: %+v, want %+v", e.Target, e, w)
		}
	}
	deps.Proofs = nil
	for _, e := range Collect(deps, Query{Source: SourceBlocklist}, now) {
		if !e.Enforced {
			t.Errorf("%s: without a proof source the old meaning must stay", e.Target)
		}
	}
}
