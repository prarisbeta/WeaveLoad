package haproxycfg

import (
	"strings"
	"testing"
)

const stateCfg = `global
        log 127.0.0.1:514 local2
        stats socket /var/lib/haproxy/stats mode 660 level admin
        maxconn 20000

defaults
        log     global
        mode    http
        maxconn 20000

frontend https_in
        bind :::443

backend https_oms
        server node01 192.168.200.108:443 check
`

func TestEnsureServerStatePersistence_AddsBothDirectives(t *testing.T) {
	got, changed := EnsureServerStatePersistence(stateCfg)
	if !changed {
		t.Fatal("a config without the directives must change")
	}
	if !strings.Contains(got, "global\n        server-state-file "+ServerStateFile+"\n") {
		t.Errorf("server-state-file missing from global:\n%s", got)
	}
	if !strings.Contains(got, "defaults\n        load-server-state-from-file global\n") {
		t.Errorf("load-server-state-from-file missing from defaults:\n%s", got)
	}
	// Nothing else moved.
	for _, keep := range []string{"stats socket /var/lib/haproxy/stats mode 660 level admin", "frontend https_in\n        bind :::443", "backend https_oms\n        server node01 192.168.200.108:443 check\n"} {
		if !strings.Contains(got, keep) {
			t.Errorf("lost %q", keep)
		}
	}
	if !HasServerStatePersistence(got) || HasServerStatePersistence(stateCfg) {
		t.Error("HasServerStatePersistence must agree with the edit")
	}
}

func TestEnsureServerStatePersistence_IsIdempotent(t *testing.T) {
	once, _ := EnsureServerStatePersistence(stateCfg)
	twice, changed := EnsureServerStatePersistence(once)
	if changed || twice != once {
		t.Error("a second run must change nothing")
	}
	if n := strings.Count(twice, stateFileDirective); n != 1 {
		t.Errorf("server-state-file appears %d times", n)
	}
	if n := strings.Count(twice, stateLoadDirective); n != 1 {
		t.Errorf("load-server-state-from-file appears %d times", n)
	}
}

func TestEnsureServerStatePersistence_CorrectsAWrongPathAndKeepsIndent(t *testing.T) {
	cfg := strings.Replace(stateCfg, "        maxconn 20000\n\ndefaults", "        server-state-file /var/lib/haproxy/server-state\n        maxconn 20000\n\ndefaults", 1)
	cfg = strings.Replace(cfg, "        mode    http\n", "        mode    http\n\tload-server-state-from-file none\n", 1)
	got, changed := EnsureServerStatePersistence(cfg)
	if !changed {
		t.Fatal("wrong values must be corrected")
	}
	if strings.Contains(got, "/var/lib/haproxy/server-state") || strings.Contains(got, "file none") {
		t.Errorf("wrong values survived:\n%s", got)
	}
	if !strings.Contains(got, "\tload-server-state-from-file global\n") {
		t.Errorf("the tab indent of the corrected line was not kept:\n%s", got)
	}
}

func TestEnsureServerStatePersistence_EveryDefaultsSectionAndNoGlobal(t *testing.T) {
	two := stateCfg + "\ndefaults tcp_defaults\n        mode tcp\n"
	got, _ := EnsureServerStatePersistence(two)
	if n := strings.Count(got, stateLoadDirective); n != 2 {
		t.Errorf("every defaults section needs the load directive, found %d", n)
	}
	// A config with no global section cannot name a state file; it must not panic or invent one.
	noGlobal := "defaults\n        mode http\n"
	if g, _ := EnsureServerStatePersistence(noGlobal); strings.Contains(g, stateFileDirective) {
		t.Error("no global section: nothing to add the state file to")
	}
}

func TestEnsureServerStatePersistence_IgnoresCommentsAndOtherSections(t *testing.T) {
	cfg := "global\n        # server-state-file /somewhere\n        maxconn 1\n\ndefaults\n        mode http\n\nbackend b\n        # load-server-state-from-file global\n        server s 1.1.1.1:80\n"
	got, _ := EnsureServerStatePersistence(cfg)
	if !strings.Contains(got, "global\n        server-state-file "+ServerStateFile) {
		t.Errorf("a commented directive must not count as present:\n%s", got)
	}
	if strings.Contains(got[strings.Index(got, "backend b"):], "\n        load-server-state-from-file global\n        server s") {
		t.Error("the backend must not receive the defaults directive")
	}
}
