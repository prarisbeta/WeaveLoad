package haproxycfg

import (
	"strings"
	"testing"
)

const (
	allowSrc = "!{ src -f /etc/haproxy/maps/allowlist_ip.lst }"
	allowCF  = "!{ req.hdr_ip(CF-Connecting-IP) -f /etc/haproxy/maps/allowlist_ip.lst }"
)

func lineWith(t *testing.T, lines []string, needle string) string {
	t.Helper()
	for _, l := range lines {
		if strings.Contains(l, needle) {
			return l
		}
	}
	t.Fatalf("no line contains %q in:\n%s", needle, strings.Join(lines, "\n"))
	return ""
}

// Behind Cloudflare, src is a Cloudflare address, so the allowlist has to be
// matched against the client address Cloudflare forwards. The forwarded
// header is only trusted on the Cloudflare branch.
func TestRateLimitLines_CloudflareAllowlistMatchesRealClientIP(t *testing.T) {
	lines := rateLimitLines("", RateLimitSpec{RPS: 20, Action: "deny", IgnoreCloudflare: true})

	limit := lineWith(t, lines, "table_http_req_rate() gt 20")
	groups := strings.Split(limit, "||")
	if len(groups) != 2 {
		t.Fatalf("want two OR groups, got %q", limit)
	}
	if !strings.Contains(groups[0], "is_cloudflare") || !strings.Contains(groups[0], allowCF) {
		t.Errorf("Cloudflare group must exempt CF-Connecting-IP on the allowlist: %q", groups[0])
	}
	if strings.Contains(groups[0], allowSrc) {
		t.Errorf("Cloudflare group checks src (a Cloudflare IP) against the allowlist: %q", groups[0])
	}
	if !strings.Contains(groups[1], "!is_cloudflare") || !strings.Contains(groups[1], allowSrc) {
		t.Errorf("direct group must exempt src on the allowlist: %q", groups[1])
	}
	if strings.Contains(groups[1], "CF-Connecting-IP") {
		t.Errorf("direct group must not trust a client-supplied CF-Connecting-IP: %q", groups[1])
	}

	room := lineWith(t, lines, "ratelimit_host.map")
	rg := strings.Split(room, "||")
	if len(rg) != 2 || !strings.Contains(rg[0], allowSrc) || !strings.Contains(rg[0], "!is_cloudflare") ||
		!strings.Contains(rg[1], "is_cloudflare") || !strings.Contains(rg[1], allowCF) {
		t.Errorf("waiting-room deny must exempt allowlisted clients on both paths: %q", room)
	}

	block := lineWith(t, lines, "blocklist_ip.lst")
	if !strings.Contains(block, allowSrc) {
		t.Errorf("blocklist deny must exempt allowlisted clients: %q", block)
	}
}

func TestRateLimitLines_DirectAllowlistOnWaitingRoom(t *testing.T) {
	lines := rateLimitLines("", RateLimitSpec{RPS: 20, Action: "deny"})
	if room := lineWith(t, lines, "ratelimit_host.map"); !strings.Contains(room, allowSrc) {
		t.Errorf("waiting-room deny must exempt allowlisted clients: %q", room)
	}
	if block := lineWith(t, lines, "blocklist_ip.lst"); !strings.Contains(block, allowSrc) {
		t.Errorf("blocklist deny must exempt allowlisted clients: %q", block)
	}
}

func TestWAFDenyCondition_TrustsForwardedIPOnlyFromCloudflare(t *testing.T) {
	cond := WAFDenyCondition(nil)
	groups := strings.Split(cond, "||")
	if len(groups) != 2 {
		t.Fatalf("want two OR groups, got %q", cond)
	}
	for _, g := range groups {
		if !strings.Contains(g, "{ var(txn.waf.action) -m str deny }") || !strings.Contains(g, allowSrc) {
			t.Errorf("each group must require the agent's deny and exempt src on the allowlist: %q", g)
		}
	}
	if !strings.Contains(groups[0], "!{ src "+CloudflareCIDRs+" }") {
		t.Errorf("first group must cover traffic not from Cloudflare: %q", groups[0])
	}
	if !strings.Contains(groups[1], allowCF) {
		t.Errorf("second group must exempt the forwarded client IP: %q", groups[1])
	}
	if strings.Contains(cond, "txn.waf.error") {
		t.Error("never deny on the agent's error (fail-open)")
	}
}

func TestSetWAFBlock_HostsApplyToBothGroups(t *testing.T) {
	cfg := "frontend web\n    bind :80\n" + wafIndent + WAFBegin + "\n" + wafIndent + "filter spoe\n" + wafIndent + WAFEnd + "\n    default_backend b\n"
	out, err := SetWAFBlock(cfg, true, []string{"a.example.id"})
	if err != nil {
		t.Fatal(err)
	}
	deny := lineWith(t, strings.Split(out, "\n"), WAFDenyMark)
	if n := strings.Count(deny, "-m str a.example.id }"); n != 2 {
		t.Errorf("host limit must apply to both groups, found %d times: %q", n, deny)
	}
	if got := WAFBlockHosts(out); len(got) != 1 || got[0] != "a.example.id" {
		t.Errorf("WAFBlockHosts = %v", got)
	}
}
