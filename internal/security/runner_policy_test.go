package security

import (
	"testing"

	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/store"
)

type captureSubmitter struct{ got []policy.Action }

func (c *captureSubmitter) Submit(a policy.Action) (store.PolicyAction, policy.Decision, error) {
	c.got = append(c.got, a)
	return store.PolicyAction{}, policy.Decision{Allowed: true}, nil
}

func TestProposeBlocks_CTIWithScoreAndHighSeverityAsProposal(t *testing.T) {
	sub := &captureSubmitter{}
	r := &Runner{Policy: sub}
	dets := []Detection{
		{Rule: RuleThreatIntel, Severity: SeverityCritical, SubjectType: SubjectIP, Subject: "9.9.9.1", Count: 2, Evidence: map[string]any{"mitre": []string{"T1190"}}},
		{Rule: RuleThreatIntel, Severity: SeverityHigh, SubjectType: SubjectIP, Subject: "9.9.9.2"},         // high: proposal only
		{Rule: RuleBruteForce, Severity: SeverityCritical, SubjectType: SubjectIP, Subject: "9.9.9.3"},      // high: proposal only
		{Rule: RuleThreatIntel, Severity: SeverityCritical, SubjectType: SubjectIP, Subject: "9.9.9.4"},     // score too low
		{Rule: RuleThreatIntel, Severity: SeverityCritical, SubjectType: SubjectBackend, Subject: "be_one"}, // not an IP
	}
	r.proposeBlocks(dets, map[string]float64{"9.9.9.1": 75, "9.9.9.2": 90, "9.9.9.3": 90, "9.9.9.4": 20}, nil)

	if len(sub.got) != 3 {
		t.Fatalf("submitted %d actions, want the CTI one plus two high-severity proposals: %+v", len(sub.got), sub.got)
	}
	for _, h := range sub.got[1:] {
		if h.Source != "auto:high_severity" || h.MaxMode != policy.ModePropose {
			t.Errorf("high-severity action must be propose-only: %+v", h)
		}
	}
	a := sub.got[0]
	if a.Type != policy.BlockIP || a.Target != "9.9.9.1" || a.Source != "rule:cti_critical" || a.Evidence == "" {
		t.Errorf("action = %+v", a)
	}
	if a.MaxMode != "" {
		t.Errorf("detector-sourced actions may run automatically when policy allows, MaxMode = %q", a.MaxMode)
	}
}

func TestProposeBlocks_NilPolicyIsNoOp(t *testing.T) {
	r := &Runner{}
	r.proposeBlocks([]Detection{{Rule: RuleThreatIntel, Severity: SeverityCritical, SubjectType: SubjectIP, Subject: "9.9.9.1"}}, map[string]float64{"9.9.9.1": 99}, nil)
}

func TestProposeBlocks_WAFVerdictIsProposeOnly(t *testing.T) {
	sub := &captureSubmitter{}
	r := &Runner{Policy: sub}
	dets := []Detection{
		{Rule: RuleWAFBlock, Severity: SeverityHigh, SubjectType: SubjectIP, Subject: "9.9.9.1", Count: 4, Fingerprint: "fp-waf"},
		{Rule: RuleWAFAnomaly, Severity: SeverityHigh, SubjectType: SubjectIP, Subject: "9.9.9.2"}, // no verdict: never proposed
		{Rule: RuleWAFBlock, Severity: SeverityMedium, SubjectType: SubjectIP, Subject: "9.9.9.3"},
	}
	r.proposeBlocks(dets, map[string]float64{"9.9.9.1": 70, "9.9.9.2": 90, "9.9.9.3": 90}, map[string]int64{"fp-waf": 42})
	if len(sub.got) != 1 {
		t.Fatalf("submitted %d actions, want only the waf_block verdict: %+v", len(sub.got), sub.got)
	}
	a := sub.got[0]
	if a.Source != "auto:waf" || a.MaxMode != policy.ModePropose || a.EventID != 42 || a.Target != "9.9.9.1" {
		t.Errorf("action = %+v, want auto:waf capped at propose and linked to event 42", a)
	}
}
