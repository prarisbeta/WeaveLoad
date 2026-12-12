package signals

import (
	"testing"
	"time"

	"haproxy-gui/internal/notify"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/store"
)

type nopExec struct{ blocked []string }

func (n *nopExec) BlockIP(ip string) error      { n.blocked = append(n.blocked, ip); return nil }
func (n *nopExec) UnblockIP(string) error       { return nil }
func (n *nopExec) Drain(string, string) error   { return nil }
func (n *nopExec) Undrain(string, string) error { return nil }

type countNotifier struct{ n int }

func (c *countNotifier) Notify(notify.Notice) { c.n++ }

func newHub(t *testing.T) (*store.Store, *Hub, *countNotifier) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	n := &countNotifier{}
	return st, &Hub{Store: st, Notifier: n}, n
}

func event(t *testing.T, st *store.Store, fp, rule, sev, ip string) store.SecurityEvent {
	t.Helper()
	now := time.Now()
	ev := store.SecurityEvent{Fingerprint: fp, Rule: rule, Severity: sev, SubjectType: "ip", Subject: ip, FirstSeen: now, LastSeen: now, Count: 3}
	id, _, err := st.UpsertSecurityEvent(ev)
	if err != nil {
		t.Fatal(err)
	}
	ev.ID = id
	return ev
}

func alerts(t *testing.T, st *store.Store) []store.Alert {
	t.Helper()
	a, err := st.ListAlerts()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSecurityEvent_HighOncePerSeverityLowNever(t *testing.T) {
	st, hub, n := newHub(t)
	low := event(t, st, "fp-low", "path_scan", "low", "203.0.113.1")
	hub.SecurityEvent(low)
	if got := alerts(t, st); len(got) != 0 {
		t.Fatalf("low severity raised %d alerts", len(got))
	}

	ev := event(t, st, "fp-high", "brute_force", "high", "203.0.113.9")
	for i := 0; i < 3; i++ { // every detection tick re-reports the event
		hub.SecurityEvent(ev)
	}
	got := alerts(t, st)
	if len(got) != 1 || got[0].EventID != ev.ID || got[0].Rule != "security:brute_force" || n.n != 1 {
		t.Fatalf("alerts = %+v, notifications = %d; want one linked alert and one notification", got, n.n)
	}

	// Acknowledged alerts stay acknowledged; a severity rise is news again.
	if err := st.AckAlert(got[0].ID, "op@example.com"); err != nil {
		t.Fatal(err)
	}
	hub.SecurityEvent(ev)
	ev.Severity = "critical"
	hub.SecurityEvent(ev)
	if got := alerts(t, st); len(got) != 2 || got[0].Severity != "critical" {
		t.Errorf("after ack + escalation alerts = %+v, want a new critical alert only", got)
	}
}

func TestPolicy_ProposeThenApproveAcksPendingAlert(t *testing.T) {
	st, hub, _ := newHub(t)
	exec := &nopExec{}
	eng := &policy.Engine{Repo: st, Exec: exec, Audit: st, Observer: hub}
	c := eng.Config()
	c.AutoRules = []string{} // this test is about the proposal, not auto-blocking
	if err := eng.SaveConfig(c, "test"); err != nil {
		t.Fatal(err)
	}
	ev := event(t, st, "fp-ti", "threat_intel", "critical", "198.51.100.7")

	rec, d, err := eng.Submit(policy.Action{Type: policy.BlockIP, Target: "::ffff:198.51.100.7", Reason: "critical threat-intel detection", Source: "rule:cti_critical", EventID: ev.ID})
	if err != nil || !d.Allowed || rec.Status != "pending" {
		t.Fatalf("submit = %+v %+v %v, want a pending proposal (default mode propose)", rec, d, err)
	}
	if rec.Target != "198.51.100.7" || rec.EventID != ev.ID {
		t.Errorf("recorded target %q event %d, want plain IPv4 linked to event %d", rec.Target, rec.EventID, ev.ID)
	}
	got := alerts(t, st)
	if len(got) != 1 || got[0].Rule != "policy:pending" || got[0].PolicyActionID != rec.ID || got[0].EventID != ev.ID {
		t.Fatalf("alerts = %+v, want one policy:pending alert linked to action and event", got)
	}

	if _, err := eng.Approve(rec.ID, "op@example.com"); err != nil {
		t.Fatal(err)
	}
	got = alerts(t, st)
	var pending, executed store.Alert
	for _, a := range got {
		switch a.Rule {
		case "policy:pending":
			pending = a
		case "policy:executed":
			executed = a
		}
	}
	if pending.Status != "acked" || pending.AckedBy != "op@example.com" {
		t.Errorf("pending alert = %+v, want acknowledged by the approver", pending)
	}
	if executed.ID == 0 || executed.IncidentID != 0 {
		t.Errorf("executed alert = %+v, want one and no auto-incident for a human approval", executed)
	}
}

func TestPolicy_AutoExecutedBlockOpensThenJoinsIncident(t *testing.T) {
	st, hub, _ := newHub(t)
	eng := &policy.Engine{Repo: st, Exec: &nopExec{}, Audit: st, Observer: hub}
	c := eng.Config()
	c.Modes[policy.BlockIP] = policy.ModeAuto
	if err := eng.SaveConfig(c, "test"); err != nil {
		t.Fatal(err)
	}

	ev := event(t, st, "fp-ti-1", "threat_intel", "critical", "198.51.100.8")
	rec, _, err := eng.Submit(policy.Action{Type: policy.BlockIP, Target: "198.51.100.8", Reason: "x", Source: "rule:cti_critical", EventID: ev.ID})
	if err != nil || rec.Status != "executed" {
		t.Fatalf("submit = %+v %v, want executed", rec, err)
	}
	stored, err := st.GetPolicyAction(rec.ID)
	if err != nil || stored.IncidentID == 0 {
		t.Fatalf("policy action = %+v %v, want it linked to a new incident", stored, err)
	}
	_, events, _, err := st.GetIncident(stored.IncidentID)
	if err != nil || len(events) != 1 || events[0].ID != ev.ID {
		t.Fatalf("incident events = %+v %v, want the triggering event", events, err)
	}
	if acts, _ := st.ListPolicyActionsForIncident(stored.IncidentID); len(acts) != 1 {
		t.Errorf("incident policy actions = %+v", acts)
	}
	if al, _ := st.ListAlertsForIncident(stored.IncidentID); len(al) == 0 {
		t.Error("incident shows no alerts")
	}

	// A later auto-block of the same IP from another event joins the open incident.
	if err := eng.Revert(rec.ID, "op"); err != nil {
		t.Fatal(err)
	}
	ev2 := event(t, st, "fp-ti-2", "threat_intel", "critical", "198.51.100.8")
	rec2, _, _ := eng.Submit(policy.Action{Type: policy.BlockIP, Target: "198.51.100.8", Reason: "y", Source: "rule:cti_critical", EventID: ev2.ID})
	if s2, _ := st.GetPolicyAction(rec2.ID); s2.IncidentID != stored.IncidentID {
		t.Errorf("second auto-block incident = %d, want the open incident %d", s2.IncidentID, stored.IncidentID)
	}
}

func TestPolicy_RefusedLeavesOneAlertAndAuditPerDay(t *testing.T) {
	st, hub, _ := newHub(t)
	eng := &policy.Engine{Repo: st, Exec: &nopExec{}, Audit: st, Observer: hub}
	c := eng.Config()
	c.KillSwitch = true
	if err := eng.SaveConfig(c, "test"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, d, _ := eng.Submit(policy.Action{Type: policy.BlockIP, Target: "192.0.2.10", Reason: "r", Source: "rule:cti_critical"}); d.Allowed {
			t.Fatal("kill switch must refuse")
		}
	}
	got := alerts(t, st)
	if len(got) != 1 || got[0].Rule != "policy:refused" {
		t.Fatalf("alerts = %+v, want one policy:refused alert", got)
	}
	entries, err := st.ListAudit(store.AuditFilter{Action: "policy.refused"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("audit entries = %d, want 1", len(entries))
	}
}

func TestPolicy_DuplicateRefusalIsNotAnAlert(t *testing.T) {
	st, hub, _ := newHub(t)
	eng := &policy.Engine{Repo: st, Exec: &nopExec{}, Audit: st, Observer: hub}
	// A block stored before IPs were normalised still counts as the same target.
	if _, err := st.CreatePolicyAction(store.PolicyAction{Type: "block_ip", Target: "::ffff:192.0.2.20", Status: "executed"}); err != nil {
		t.Fatal(err)
	}
	if _, d, _ := eng.Submit(policy.Action{Type: policy.BlockIP, Target: "192.0.2.20", Reason: "r", Source: "rule:cti_critical"}); d.Allowed {
		t.Fatal("a block already in force (mapped spelling) must not be duplicated")
	}
	if got := alerts(t, st); len(got) != 0 {
		t.Errorf("alerts = %+v, want none for a duplicate", got)
	}
}
