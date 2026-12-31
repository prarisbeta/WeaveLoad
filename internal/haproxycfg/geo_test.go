package haproxycfg

import (
	"strings"
	"testing"
)

// SetGeoBlock is one rule for all pools in the given mode, "off" for none.
func SetGeoBlock(content string, frontends []string, mode string) (string, error) {
	var rules []GeoRule
	if mode != "off" {
		rules = []GeoRule{{ID: 1, Action: mode, Match: "list", File: GeoFile}}
	}
	return SetGeoRules(content, frontends, rules)
}

func mustGeo(t *testing.T, content, mode string) string {
	t.Helper()
	out, err := SetGeoBlock(content, publicFronts, mode)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSetGeoBlockDeny(t *testing.T) {
	out := mustGeo(t, layerCfg, "deny")
	if n := strings.Count(out, GeoBegin); n != 2 {
		t.Fatalf("blocks = %d, want one per public frontend", n)
	}
	for _, want := range []string{
		"acl gui_geo_cf src " + CloudflareCIDRs,
		"deny_status 403 if !gui_geo_cf { src -f " + GeoFile + " } !{ src -f " + allowlistFile + " }",
		"deny_status 403 if gui_geo_cf { req.hdr_ip(CF-Connecting-IP) -f " + GeoFile + " } !{ req.hdr_ip(CF-Connecting-IP) -f " + allowlistFile + " }",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	front := out[strings.Index(out, "frontend http_in"):]
	if strings.Index(front, GeoEnd) > strings.Index(front, "default_backend") {
		t.Error("block is after the routing line")
	}
	if GeoMode(out) != "deny" {
		t.Error("GeoMode", GeoMode(out))
	}
}

func TestSetGeoBlockLog(t *testing.T) {
	out := mustGeo(t, layerCfg, "log")
	if strings.Contains(out, "deny_status 403 if !gui_geo_cf") {
		t.Error("log mode must not deny")
	}
	if n := strings.Count(out, "http-request set-var(txn.gui_layer) str(geolog) if "); n != 4 {
		t.Errorf("geolog lines = %d, want 4", n)
	}
	if GeoMode(out) != "log" {
		t.Error("GeoMode", GeoMode(out))
	}
}

func TestSetGeoBlockOffRestores(t *testing.T) {
	for _, x := range []string{layerCfg, strings.ReplaceAll(layerCfg, "\n", "\r\n")} {
		on := mustGeo(t, x, "deny")
		if strings.Contains(x, "\r\n") && strings.Count(on, "\r\n") != strings.Count(on, "\n") {
			t.Error("mixed line endings")
		}
		if got := mustGeo(t, on, "off"); got != x {
			t.Errorf("off did not restore the text:\n%q", got)
		}
		if GeoMode(x) != "off" {
			t.Error("GeoMode of a plain config", GeoMode(x))
		}
	}
}

func TestSetGeoBlockTwice(t *testing.T) {
	once := mustGeo(t, layerCfg, "deny")
	if mustGeo(t, once, "deny") != once {
		t.Error("not idempotent")
	}
	if got, want := mustGeo(t, once, "log"), mustGeo(t, layerCfg, "log"); got != want {
		t.Errorf("changing mode left something behind:\n%s", got)
	}
}

func TestSetGeoBlockEdges(t *testing.T) {
	if _, err := SetGeoBlock(layerCfg, []string{"nope"}, "deny"); err == nil {
		t.Error("missing frontend accepted")
	}
	if _, err := SetGeoBlock(layerCfg, publicFronts, "maybe"); err == nil {
		t.Error("unknown mode accepted")
	}
	tcp := "frontend http_in\n    mode tcp\n    bind :80\n"
	if got, err := SetGeoBlock(tcp, []string{"http_in"}, "deny"); err != nil || got != tcp {
		t.Errorf("tcp frontend: %q %v", got, err)
	}
	// A frontend without routing lines, at the end of the file.
	last := "frontend http_in\n    bind :80\n\n"
	on, err := SetGeoBlock(last, []string{"http_in"}, "deny")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(on, GeoEnd+"\n\n") {
		t.Errorf("block not before the trailing blank line:\n%q", on)
	}
}

func TestGeoBlockAfterBlocklist(t *testing.T) {
	blocked, _, err := EnsureBlocklistDeny(layerCfg, publicFronts)
	if err != nil {
		t.Fatal(err)
	}
	out := mustGeo(t, blocked, "deny")
	front := out[strings.Index(out, "frontend http_in"):]
	if strings.Index(front, BlocklistEnd) > strings.Index(front, GeoBegin) {
		t.Error("geo block is before the blocklist")
	}
}

func TestLayerMarksGeo(t *testing.T) {
	marked := mustMark(t, mustGeo(t, withEveryDeny(t), "deny"))
	lines := strings.Split(marked, "\n")
	n := 0
	for i, l := range lines {
		if strings.Contains(l, "deny_status 403 if") && strings.Contains(l, "gui_geo_cf") {
			if !strings.Contains(lines[i-1], "str(geo) if ") {
				t.Errorf("no geo mark before %q", l)
			}
			n++
		}
	}
	if n != 4 {
		t.Errorf("geo denies = %d, want 4", n)
	}
	// A later rate limit edit keeps the block, and marking again marks it.
	edited, _, err := SetRateLimit(marked, "web", RateLimitSpec{RPS: 99, Action: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	again := mustMark(t, edited)
	if strings.Count(again, GeoBegin) != 2 || strings.Count(again, "str(geo) if ") != 4 {
		t.Errorf("geo block or marks lost after a rate limit edit:\n%s", again)
	}
}

func TestGeoBlockLetsACMEThrough(t *testing.T) {
	for _, mode := range []string{"deny", "log"} {
		out := mustGeo(t, layerCfg, mode)
		if n := strings.Count(out, "!{ var(txn.gui_acme) -m bool }"); n != 4 {
			t.Errorf("%s: certificate renewal exempt on %d of 4 lines", mode, n)
		}
	}
}
