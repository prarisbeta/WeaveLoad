package haproxycfg

import (
	"strings"
	"testing"
)

func mustCrawlers(t *testing.T, content string, deny, watch bool) string {
	t.Helper()
	out, err := SetCrawlerBlock(content, publicFronts, deny, watch)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSetCrawlerBlock(t *testing.T) {
	out := mustCrawlers(t, layerCfg, true, true)
	if n := strings.Count(out, CrawlerBegin); n != 2 {
		t.Fatalf("blocks = %d, want one per public frontend", n)
	}
	ua := "{ req.fhdr(user-agent) -i -m sub -f "
	for _, want := range []string{
		"acl gui_bot_cf src " + CloudflareCIDRs,
		"deny_status 403 if !gui_bot_cf " + ua + CrawlerDenyFile + " } !{ src -f " + allowlistFile + " } !{ path_beg /.well-known/acme-challenge/ }",
		"deny_status 403 if gui_bot_cf " + ua + CrawlerDenyFile + " } !{ req.hdr_ip(CF-Connecting-IP) -f " + allowlistFile + " }",
		"str(botlog) if !gui_bot_cf " + ua + CrawlerLogFile + " }",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	front := out[strings.Index(out, "frontend http_in"):]
	if strings.Index(front, CrawlerEnd) > strings.Index(front, "default_backend") {
		t.Error("block is after the routing line")
	}
	if mustCrawlers(t, out, true, true) != out {
		t.Error("not idempotent")
	}
	if got := mustCrawlers(t, out, false, false); got != layerCfg {
		t.Errorf("removing did not restore the text:\n%q", got)
	}
}

func TestCrawlerBlockModes(t *testing.T) {
	for _, c := range []struct{ deny, watch bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		deny, watch := CrawlerRules(mustCrawlers(t, layerCfg, c.deny, c.watch))
		if deny != c.deny || watch != c.watch {
			t.Errorf("CrawlerRules = %v %v, want %v %v", deny, watch, c.deny, c.watch)
		}
	}
}

func TestCrawlerBlockAfterGeoAndMarked(t *testing.T) {
	out := mustCrawlers(t, mustGeo(t, layerCfg, "deny"), true, false)
	front := out[strings.Index(out, "frontend http_in"):]
	if strings.Index(front, GeoEnd) > strings.Index(front, CrawlerBegin) {
		t.Error("crawler block is before the geo block")
	}
	marked := mustMark(t, out)
	if n := strings.Count(marked, "str(bot) if "); n != 4 {
		t.Errorf("bot marks = %d, want 4", n)
	}
}
