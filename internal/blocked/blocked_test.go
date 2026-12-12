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
