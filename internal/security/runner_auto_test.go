package security

import (
	"testing"

	"haproxy-gui/internal/policy"
)

func TestRuleActions_TrapAndFakeCrawlerAreAutoSources(t *testing.T) {
	trap := Detection{Rule: RuleTrapHit, SubjectType: SubjectIP, Subject: "198.51.100.7", Count: 2}
	fake := Detection{Rule: RuleFakeCrawler, SubjectType: SubjectIP, Subject: "203.0.113.5"}
	for _, d := range []Detection{trap, fake} {
		acts := ruleActions(d, nil)
		if len(acts) != 1 || acts[0].Source != "rule:"+string(d.Rule) || acts[0].MaxMode != "" {
			t.Errorf("%s: actions = %+v", d.Rule, acts)
		}
	}
}

// TestRunner_ClusterAttackBlocksMembersWithinHourlyCap checks that a
// fingerprint cluster yields one block per member, all auto-eligible.
func TestRunner_ClusterAttackBlocksMembersWithinHourlyCap(t *testing.T) {
	members := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}
	d := Detection{
		Rule: RuleClusterAttack, Severity: SeverityHigh, SubjectType: SubjectCluster, Subject: "fp:3fa2c1d9",
		Evidence:    map[string]any{"kind": "fp", "blockable": true, "members": members},
		Fingerprint: "cluster|fp:3fa2c1d9|20261212",
	}
	sub := &captureSubmitter{}
	r := &Runner{Policy: sub}
	r.proposeBlocks([]Detection{d}, nil, nil)
	if len(sub.got) != len(members) {
		t.Fatalf("got %d actions, want %d", len(sub.got), len(members))
	}
	for i, a := range sub.got {
		if a.Type != policy.BlockIP || a.Target != members[i] || a.Source != "rule:cluster_attack" {
			t.Errorf("action %d = %+v", i, a)
		}
	}
}

func TestRuleActions_ASNClusterNeverBlocked(t *testing.T) {
	d := Detection{
		Rule: RuleClusterAttack, SubjectType: SubjectCluster, Subject: "asn:64500",
		Evidence: map[string]any{"kind": "asn", "blockable": false, "members": []string{"198.51.100.9"}},
	}
	if acts := ruleActions(d, nil); len(acts) != 0 {
		t.Errorf("ASN cluster produced %+v", acts)
	}
}

func TestRuleActions_NetClusterBlocksCIDR(t *testing.T) {
	d := Detection{
		Rule: RuleClusterAttack, SubjectType: SubjectCluster, Subject: "net:203.0.113.0/24",
		Evidence: map[string]any{"kind": "net", "blockable": true},
	}
	acts := ruleActions(d, nil)
	if len(acts) != 1 || acts[0].Target != "203.0.113.0/24" {
		t.Errorf("net cluster actions = %+v", acts)
	}
}
