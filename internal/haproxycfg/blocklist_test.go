package haproxycfg

import (
	"strings"
	"testing"
)

const blCfg = `global
    daemon

frontend http_in
    bind :80
    mode http
    use_backend %[req.hdr(host)] if { hdr(host) -m found }

frontend https_in
    bind :443 ssl crt /etc/haproxy/ssl/
    http-request set-header X-Forwarded-Proto https
    default_backend b1

frontend https_gui_in
    bind :9443
    tcp-request connection reject unless { src -f /etc/haproxy/maps/admin_allow.lst }
    default_backend gui

frontend tcp_in
    mode tcp
    bind :3306
    default_backend db

backend b1
    server s1 10.0.0.1:80
`

func TestEnsureBlocklistDeny_InsertsBeforeRoutingOnceAndOnlyNamed(t *testing.T) {
	out, changed, err := EnsureBlocklistDeny(blCfg, []string{"http_in", "https_in"})
	if err != nil || len(changed) != 2 {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if strings.Count(out, BlocklistBegin) != 2 {
		t.Errorf("want 2 blocks:\n%s", out)
	}
	// deny comes before the routing line in each frontend
	for _, route := range []string{"use_backend %[req.hdr(host)]", "default_backend b1"} {
		if strings.Index(out, BlocklistEnd) > strings.Index(out, route) && strings.Index(out, "frontend http_in") < strings.Index(out, route) {
			t.Errorf("deny must precede %q", route)
		}
	}
	gui := out[strings.Index(out, "frontend https_gui_in"):strings.Index(out, "frontend tcp_in")]
	if strings.Contains(gui, "blocklist") {
		t.Error("GUI frontend must not be touched")
	}
	again, changed2, _ := EnsureBlocklistDeny(out, []string{"http_in", "https_in"})
	if again != out || len(changed2) != 0 {
		t.Error("second run must change nothing")
	}
}

func TestEnsureBlocklistDeny_CloudflareAllowlistAndErrors(t *testing.T) {
	out, _, _ := EnsureBlocklistDeny(blCfg, []string{"https_in"})
	for _, want := range []string{"req.hdr_ip(CF-Connecting-IP) -f /etc/haproxy/maps/blocklist_ip.lst", "!{ src -f /etc/haproxy/maps/allowlist_ip.lst }", "acl gui_cf src 173.245.48.0/20"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if _, _, err := EnsureBlocklistDeny(blCfg, []string{"nope"}); err == nil {
		t.Error("unknown frontend must error")
	}
	skipped, changed, err := EnsureBlocklistDeny(blCfg, []string{"tcp_in"})
	if err != nil || len(changed) != 0 || skipped != blCfg {
		t.Error("tcp frontend must be skipped")
	}
}

func TestBlocklistEnforced_AndRemove(t *testing.T) {
	out, _, _ := EnsureBlocklistDeny(blCfg, []string{"https_in"})
	st := BlocklistEnforced(out, []string{"http_in", "https_in", "ghost"})
	if st["http_in"] || !st["https_in"] {
		t.Errorf("state = %v", st)
	}
	if _, ok := st["ghost"]; ok {
		t.Error("missing frontend must be absent")
	}
	if RemoveBlocklistDeny(out) != blCfg {
		t.Error("remove must restore the original text")
	}
}
