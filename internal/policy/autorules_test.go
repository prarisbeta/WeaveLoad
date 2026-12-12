package policy

import (
	"testing"
	"time"
)

func TestAutoRule_RunsImmediatelyWithAutoTTL(t *testing.T) {
	h := newHarness(t, ModePropose)
	rec, d, err := h.e.Submit(Action{Type: BlockIP, Target: "9.9.9.9", Source: "rule:trap_hit"})
	if err != nil || !d.Allowed {
		t.Fatalf("submit: err=%v decision=%+v", err, d)
	}
	if rec.Status != "executed" || !h.x.blocked["9.9.9.9"] {
		t.Fatalf("auto rule must block now: rec=%+v blocked=%v", rec, h.x.blocked)
	}
	if rec.TTLSeconds != int((30 * time.Minute).Seconds()) {
		t.Errorf("TTL = %ds, want 1800", rec.TTLSeconds)
	}
}

func TestAutoRule_SourcesAIAPIUINeverAuto(t *testing.T) {
	h := newHarness(t, ModePropose)
	for _, src := range []string{"ai:copilot", "api:token1", "ui:admin@example.test", "auto:high_severity"} {
		rec, _, _ := h.e.Submit(Action{Type: BlockIP, Target: "8.8.4.4", Source: src})
		if rec.Status != "pending" {
			t.Errorf("source %s: status %q, want pending", src, rec.Status)
		}
		h.e.Reject(rec.ID, "admin")
	}
	if len(h.x.blocked) != 0 {
		t.Errorf("non-rule source blocked: %v", h.x.blocked)
	}
}

func TestAutoRule_KillSwitchStillWins(t *testing.T) {
	h := newHarness(t, ModePropose)
	c := h.e.Config()
	c.KillSwitch = true
	if err := h.e.SaveConfig(c, "admin"); err != nil {
		t.Fatal(err)
	}
	_, d, _ := h.e.Submit(Action{Type: BlockIP, Target: "9.9.9.10", Source: "rule:trap_hit"})
	if d.Allowed || len(h.x.blocked) != 0 {
		t.Fatalf("kill switch must refuse auto rule: decision=%+v blocked=%v", d, h.x.blocked)
	}
}

func TestAutoRule_ProtectedAndAllowlistedRefused(t *testing.T) {
	h := newHarness(t, ModePropose)
	c := h.e.Config()
	c.ProtectedCIDRs = []string{"10.0.0.0/8"}
	if err := h.e.SaveConfig(c, "admin"); err != nil {
		t.Fatal(err)
	}
	h.e.Allowlisted = func(ip string) bool { return ip == "9.9.9.11" }
	for _, target := range []string{"10.1.2.3", "9.9.9.11"} {
		_, d, _ := h.e.Submit(Action{Type: BlockIP, Target: target, Source: "rule:trap_hit"})
		if d.Allowed {
			t.Errorf("%s must be refused", target)
		}
	}
	if len(h.x.blocked) != 0 {
		t.Errorf("blocked despite refusal: %v", h.x.blocked)
	}
}

func TestSaveConfig_RejectsUnknownAutoRuleAndBadTTL(t *testing.T) {
	h := newHarness(t, ModePropose)
	base := h.e.Config()

	c := base
	c.AutoRules = []string{"path_scan"}
	if err := h.e.SaveConfig(c, "admin"); err == nil {
		t.Error("path_scan is not auto-eligible, want error")
	}
	for _, ttl := range []time.Duration{10 * time.Minute, 90 * time.Minute} {
		c := base
		c.AutoTTL = ttl
		if err := h.e.SaveConfig(c, "admin"); err == nil {
			t.Errorf("auto TTL %s accepted", ttl)
		}
	}
	c = base
	c.AutoRules = []string{}
	if err := h.e.SaveConfig(c, "admin"); err != nil {
		t.Fatal(err)
	}
	if got := h.e.Config().AutoRules; len(got) != 0 {
		t.Errorf("empty auto rules must stay empty after reload, got %v", got)
	}
}

func TestAutoRule_NeedsAutoRemediationLicence(t *testing.T) {
	h := newHarness(t, ModePropose)
	h.e.Allow = func(f string) bool { return f != "auto_remediation" }
	rec, _, _ := h.e.Submit(Action{Type: BlockIP, Target: "9.9.9.12", Source: "rule:trap_hit"})
	if rec.Status != "pending" || len(h.x.blocked) != 0 {
		t.Errorf("community edition must propose: rec=%+v", rec)
	}
}

func TestAutoRule_ExpiresAndIsReverted(t *testing.T) {
	h := newHarness(t, ModePropose)
	h.e.Submit(Action{Type: BlockIP, Target: "9.9.9.13", Source: "rule:trap_hit"})
	*h.clock = h.clock.Add(31 * time.Minute)
	n, err := h.e.ExpireDue()
	if err != nil || n != 1 || h.x.blocked["9.9.9.13"] {
		t.Fatalf("expire: n=%d err=%v blocked=%v", n, err, h.x.blocked)
	}
}

func TestAutoRule_ClusterCIDRMustBeSlash24(t *testing.T) {
	h := newHarness(t, ModePropose)
	rec, d, _ := h.e.Submit(Action{Type: BlockIP, Target: "203.0.113.0/24", Source: "rule:cluster_attack"})
	if !d.Allowed || rec.Status != "executed" || !h.x.blocked["203.0.113.0/24"] {
		t.Fatalf("/24 cluster block: decision=%+v rec=%+v", d, rec)
	}
	_, d, _ = h.e.Submit(Action{Type: BlockIP, Target: "198.51.0.0/16", Source: "rule:cluster_attack"})
	if d.Allowed {
		t.Error("/16 range must be refused")
	}
}
