package haproxycfg

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

var testUA = []string{"Googlebot", "bingbot"}

func mustChallenge(t *testing.T, content string, on, watch bool) string {
	t.Helper()
	out, err := SetChallengeBlock(content, publicFronts, on, watch, testUA)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSetChallengeBlock(t *testing.T) {
	for _, c := range []struct{ on, watch bool }{{true, false}, {false, true}, {true, true}} {
		out := mustChallenge(t, layerCfg, c.on, c.watch)
		if n := strings.Count(out, ChallengeBegin); n != 2 {
			t.Fatalf("blocks = %d, want one per public frontend", n)
		}
		if on, watch := ChallengeRules(out); on != c.on || watch != c.watch {
			t.Errorf("rules(%v) = %v, %v", c, on, watch)
		}
		if again := mustChallenge(t, out, c.on, c.watch); again != out {
			t.Errorf("%v: not idempotent", c)
		}
	}
	out := mustChallenge(t, layerCfg, true, true)
	for _, want := range []string{
		"http-request return status 403 content-type \"text/html; charset=utf-8\" hdr Cache-Control no-store lf-file " + ChallengePage + " if gui_ch_on !gui_ch_ok !gui_ch_free",
		"str(challenge) if gui_ch_on !gui_ch_ok !gui_ch_free",
		"str(challengelog) if gui_ch_watch !gui_ch_ok !gui_ch_free",
		"acl gui_ch_free req.fhdr(user-agent) -i -m sub Googlebot bingbot",
		"acl gui_ch_path path_beg -f " + ChallengeExemptFile,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestChallengeSkipsTCP(t *testing.T) {
	tcp := strings.Replace(layerCfg, "frontend http_in\n", "frontend http_in\n    mode tcp\n", 1)
	if n := strings.Count(mustChallenge(t, tcp, true, false), ChallengeBegin); n != 1 {
		t.Errorf("blocks = %d, want 1", n)
	}
}

func TestChallengeKeepsSecret(t *testing.T) {
	secret := regexp.MustCompile(`str\(([0-9a-f]{32})\),concat`)
	out := mustChallenge(t, layerCfg, true, false)
	first := secret.FindString(out)
	if first == "" {
		t.Fatal("no secret")
	}
	if got := secret.FindString(mustChallenge(t, out, false, true)); got != first {
		t.Errorf("secret changed: %s -> %s", first, got)
	}
	if secret.FindString(mustChallenge(t, layerCfg, true, false)) == first {
		t.Error("two new configs share a secret")
	}
}

func TestChallengeRemoved(t *testing.T) {
	for _, base := range []string{layerCfg, strings.ReplaceAll(layerCfg, "\n", "\r\n")} {
		if got := mustChallenge(t, mustChallenge(t, base, true, true), false, false); got != base {
			t.Errorf("not restored:\n%q", got)
		}
	}
}

func TestChallengeAfterDenyBlocks(t *testing.T) {
	cfg := mustCrawlers(t, layerCfg, true, false)
	out := mustChallenge(t, cfg, true, false)
	if strings.Index(out, ChallengeBegin) < strings.Index(out, CrawlerEnd) {
		t.Error("check runs before the bot rules")
	}
}

func TestChallengeRedirectsHTTP(t *testing.T) {
	want := "http-request redirect scheme https code 302 if gui_ch_on !gui_ch_free !{ ssl_fc } !gui_ch_cf"
	if !strings.Contains(mustChallenge(t, layerCfg, true, false), want) {
		t.Error("no redirect")
	}
	if strings.Contains(mustChallenge(t, layerCfg, false, true), "redirect scheme") {
		t.Error("watching must not redirect")
	}
}

func TestChallengeMissing(t *testing.T) {
	out := mustChallenge(t, layerCfg, true, false)
	if m := ChallengeMissing(out, publicFronts, true, false); len(m) != 0 {
		t.Errorf("missing = %v", m)
	}
	if m := ChallengeMissing(layerCfg, publicFronts, true, false); !slices.Equal(m, publicFronts) {
		t.Errorf("missing = %v", m)
	}
}
