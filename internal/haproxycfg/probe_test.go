package haproxycfg

import (
	"strings"
	"testing"
)

var probeFronts = []string{"http_in", "https_in"}

func TestEnsureProbe_PlacesBlocksAndIsIdempotent(t *testing.T) {
	base, _, _ := EnsureBlocklistDeny(blCfg, []string{"http_in", "https_in"})
	out, changed, err := EnsureProbe(base, []string{"http_in", "https_in"})
	if err != nil || len(changed) != 2 {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	for _, f := range []string{"http_in", "https_in"} {
		lines := strings.Split(out, "\n")
		start, end := frontendRange(lines, f)
		fe := strings.Join(lines[start:end], "\n")
		order := []string{"frontend " + f, "# haproxy-gui:probe begin",
			"bind unix@" + ProbeSocket(f) + " accept-proxy name gui_probe user root group haproxy mode 660",
			"http-request set-log-level silent if { so_name gui_probe }", "# haproxy-gui:probe end",
			BlocklistEnd, "# haproxy-gui:probe-answer begin",
			"http-request return status 204 if { so_name gui_probe }", "# haproxy-gui:probe-answer end"}
		last := -1
		for _, want := range order {
			i := strings.Index(fe, want)
			if i <= last {
				t.Fatalf("%s: %q missing or out of order", f, want)
			}
			last = i
		}
		if strings.Index(fe, "http-request") < strings.Index(fe, "probe begin") {
			t.Errorf("%s: a rule comes before the probe block", f)
		}
	}
	again, changed2, _ := EnsureProbe(out, []string{"http_in", "https_in"})
	if again != out || len(changed2) != 0 {
		t.Error("second run changed the config")
	}
	if RemoveProbe(out) != base {
		t.Error("RemoveProbe did not restore the config")
	}
	if RemoveBlocklistDeny(out) != blCfg {
		t.Error("removing the blocklist must remove the probe too")
	}
}

func TestEnsureProbe_NeedsBlocklist(t *testing.T) {
	out, changed, err := EnsureProbe(blCfg, probeFronts)
	if err == nil || out != blCfg || changed != nil {
		t.Errorf("changed=%v err=%v, want an error and the config untouched", changed, err)
	}
	base, _, _ := EnsureBlocklistDeny(blCfg, []string{"http_in"})
	if out, _, err := EnsureProbe(base, probeFronts); err == nil || out != base {
		t.Error("one frontend without the blocklist must refuse the whole change")
	}
	if _, _, err := EnsureProbe(base, []string{"ghost"}); err == nil {
		t.Error("unknown frontend accepted")
	}
}

func TestEnsureProbe_RepairsHalfInstalled(t *testing.T) {
	base, _, _ := EnsureBlocklistDeny(blCfg, probeFronts)
	full, _, _ := EnsureProbe(base, probeFronts)
	from := strings.Index(full, ProbeAnswerBegin)
	to := strings.Index(full, ProbeAnswerEnd) + len(ProbeAnswerEnd) + 1
	lineStart := strings.LastIndex(full[:from], "\n") + 1
	half := full[:lineStart] + full[to:]
	fixed, changed, err := EnsureProbe(half, probeFronts)
	if err != nil || fixed != full || len(changed) != 1 || changed[0] != "http_in" {
		t.Errorf("changed=%v err=%v, want only http_in repaired to the full install", changed, err)
	}
}

func TestEnsureProbe_SkipsTCP(t *testing.T) {
	if out, changed, err := EnsureProbe(blCfg, []string{"tcp_in"}); err != nil || out != blCfg || len(changed) != 0 {
		t.Errorf("tcp frontend: changed=%v err=%v", changed, err)
	}
}

func TestProbeStates(t *testing.T) {
	base, _, _ := EnsureBlocklistDeny(blCfg, probeFronts)
	full, _, _ := EnsureProbe(base, probeFronts)
	noAnswer := strings.Replace(full, ProbeAnswerBegin, "# gone", 1)
	st := ProbeStates(noAnswer, []string{"http_in", "https_in", "ghost"})
	if len(st) != 2 || st["http_in"] != (ProbeState{Blocklist: true}) || st["https_in"] != (ProbeState{Blocklist: true, Probe: true}) {
		t.Errorf("states = %+v", st)
	}
	if st := ProbeStates(blCfg, probeFronts); st["http_in"] != (ProbeState{}) {
		t.Errorf("bare config = %+v", st)
	}
}
