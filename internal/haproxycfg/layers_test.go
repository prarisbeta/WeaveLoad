package haproxycfg

import (
	"strings"
	"testing"
)

const layerCfg = `defaults
    mode http
    option httplog

frontend https_gui_in
    bind :9443
    http-request deny unless { src 10.0.0.1 }
    default_backend gui

frontend http_in
    bind :80
    default_backend web

frontend https_in
    bind :443
    default_backend web

backend web
    balance roundrobin
    server a 10.0.0.2:80 check

backend gui
    server g 127.0.0.1:9900
`

var publicFronts = []string{"http_in", "https_in"}

// withEveryDeny has all four kinds of GUI refusal in it.
func withEveryDeny(t *testing.T) string {
	t.Helper()
	text, _, err := EnsureBlocklistDeny(layerCfg, publicFronts)
	if err != nil {
		t.Fatal(err)
	}
	text, _, err = SetTraps(text, publicFronts, true, DefaultTrapConfig())
	if err != nil {
		t.Fatal(err)
	}
	text, err = SetWAF(text, "https_in", true, "http-request send-spoe-group waf waf-req", "backend waf_agent\n    mode tcp")
	if err != nil {
		t.Fatal(err)
	}
	text, err = SetWAFBlock(text, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	text, _, err = SetRateLimit(text, "web", RateLimitSpec{RPS: 20, Action: "tarpit", IgnoreCloudflare: true, ExcludeStatic: true})
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func mustMark(t *testing.T, content string) string {
	t.Helper()
	out, err := EnsureLayerMarks(content, publicFronts)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLayerMarksEveryDeny(t *testing.T) {
	lines := strings.Split(mustMark(t, withEveryDeny(t)), "\n")
	got := map[string]int{}
	section := ""
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) > 1 && (f[0] == "frontend" || f[0] == "backend") {
			section = f[1]
		}
		if section == "https_gui_in" || len(f) < 2 || f[0] != "http-request" {
			continue
		}
		switch f[1] {
		case "deny", "tarpit", "return":
		default:
			continue
		}
		_, cond, _ := strings.Cut(l, " if ")
		cond, _, _ = strings.Cut(cond, " #")
		prev := lines[i-1]
		if !strings.Contains(prev, "set-var(txn.gui_layer) str(") || !strings.HasSuffix(prev, " if "+cond+" "+layerMark) {
			t.Fatalf("no mark before %q, got %q", l, prev)
		}
		_, code, _ := strings.Cut(prev, "str(")
		code, _, _ = strings.Cut(code, ")")
		got[code]++
	}
	for _, code := range []string{"ip", "lim", "bot", "waf"} {
		if got[code] == 0 {
			t.Errorf("no %s mark: %v", code, got)
		}
	}
	text := strings.Join(lines, "\n")
	if !strings.Contains(text, "str(waflog) if "+WAFDenyBase) {
		t.Error("no waflog mark")
	}
	if n := strings.Count(text, "log-format "); n != 2 {
		t.Errorf("log-format in %d frontends", n)
	}
	if !strings.Contains(text, `%hr %hs gui=%[var(txn.gui_layer)]/%[var(txn.gui_ip)] %{+Q}r"`) {
		t.Error("log format suffix")
	}
}

func TestLayerMarksIdempotentAndReversible(t *testing.T) {
	for _, x := range []string{withEveryDeny(t), strings.ReplaceAll(withEveryDeny(t), "\n", "\r\n")} {
		once := mustMark(t, x)
		if mustMark(t, once) != once {
			t.Fatal("marking twice changed the text")
		}
		if StripLayerMarks(once) != x {
			t.Fatal("strip did not restore the text")
		}
		if HasLayerMarks(x) || !HasLayerMarks(once) {
			t.Fatal("HasLayerMarks")
		}
		if strings.Contains(x, "\r\n") && strings.Count(once, "\r\n") != strings.Count(once, "\n") {
			t.Fatal("mixed line endings")
		}
	}
}

func TestLayerMarksLeaveOtherFrontends(t *testing.T) {
	out := mustMark(t, withEveryDeny(t))
	gui := out[strings.Index(out, "frontend https_gui_in"):strings.Index(out, "frontend http_in")]
	if HasLayerMarks(gui) {
		t.Fatalf("GUI frontend marked:\n%s", gui)
	}
}

func TestLayerMarksRefuseCustomLogFormat(t *testing.T) {
	for _, after := range []string{"    bind :80\n", "    option httplog\n"} {
		x := strings.Replace(layerCfg, after, after+"    log-format \"%ci\"\n", 1)
		if _, err := EnsureLayerMarks(x, publicFronts); err == nil {
			t.Errorf("custom log-format after %q accepted", after)
		}
	}
}

func TestRateLimitEditsAfterMarks(t *testing.T) {
	x := withEveryDeny(t)
	marked := mustMark(t, x)
	want, err := RemoveRateLimit(x, "web")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := RemoveRateLimit(marked, "web"); err != nil || got != want {
		t.Fatalf("remove after marking: %v\n%s", err, got)
	}
	spec := RateLimitSpec{RPS: 5, Action: "deny"}
	want, _, _ = SetRateLimit(x, "web", spec)
	if got, _, err := SetRateLimit(marked, "web", spec); err != nil || got != want {
		t.Fatalf("set after marking: %v\n%s", err, got)
	}
}
