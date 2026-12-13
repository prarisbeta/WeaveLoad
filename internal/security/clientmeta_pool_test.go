package security

import (
	"testing"

	"haproxy-gui/internal/haproxylog"
)

func TestIPMeta_StampsThePoolTheRequestReached(t *testing.T) {
	var m IPMeta
	m.update(haproxylog.Line{Frontend: "https_in", Backend: "https_platinum", Server: "node01"})
	var d Detection
	m.stamp(&d)
	if d.Pool != "https_platinum" || d.Evidence["pool"] != "https_platinum" {
		t.Fatalf("Pool = %q, evidence pool = %v, want https_platinum", d.Pool, d.Evidence["pool"])
	}
}

// A request HAProxy denied never reaches a server: the "backend" in its log
// line is the frontend's own name, which is not a pool.
func TestIPMeta_NoPoolForDeniedRequests(t *testing.T) {
	var m IPMeta
	m.update(haproxylog.Line{Frontend: "http_in", Backend: "http_in", Server: "<NOSRV>"})
	var d Detection
	m.stamp(&d)
	if d.Pool != "" || d.Evidence["pool"] != nil {
		t.Fatalf("Pool = %q, evidence pool = %v, want none", d.Pool, d.Evidence["pool"])
	}
}

func TestIPMeta_StampKeepsAPoolTheRuleAlreadySet(t *testing.T) {
	var m IPMeta
	m.update(haproxylog.Line{Frontend: "https_in", Backend: "https_other", Server: "node01"})
	d := Detection{Pool: "http_backend_abuse_pool"}
	m.stamp(&d)
	if d.Pool != "http_backend_abuse_pool" {
		t.Fatalf("Pool = %q, want the rule's own pool kept", d.Pool)
	}
}
