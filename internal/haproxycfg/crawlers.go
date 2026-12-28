package haproxycfg

import "strings"

// Markers and list files of the per-crawler rule in public frontends.
const (
	CrawlerBegin = "# haproxy-gui:crawlers begin"
	CrawlerEnd   = "# haproxy-gui:crawlers end"

	// The lists hold one User-Agent token per line.
	CrawlerDenyFile = "/etc/haproxy/maps/bot_deny.lst"
	CrawlerLogFile  = "/etc/haproxy/maps/bot_log.lst"

	crawlerWatch = "set-var(txn.gui_layer) str(botlog)"
)

// crawlerLines is the fenced block. fhdr takes the whole User-Agent; hdr would
// split it at its commas.
func crawlerLines(deny, watch bool) []string {
	out := []string{CrawlerBegin, "acl gui_bot_cf src " + CloudflareCIDRs}
	rule := func(action, file string) {
		for _, v := range []struct{ when, sample string }{{"!gui_bot_cf", "src"}, {"gui_bot_cf", "req.hdr_ip(CF-Connecting-IP)"}} {
			out = append(out, "http-request "+action+" if "+v.when+" { req.fhdr(user-agent) -i -m sub -f "+file+" } !{ "+
				v.sample+" -f "+allowlistFile+" } !{ path_beg /.well-known/acme-challenge/ }")
		}
	}
	if deny {
		rule("deny deny_status 403", CrawlerDenyFile)
	}
	if watch {
		rule(crawlerWatch, CrawlerLogFile)
	}
	return append(out, CrawlerEnd)
}

// SetCrawlerBlock puts the rule into every named frontend that speaks HTTP.
// With neither deny nor watch it removes it.
func SetCrawlerBlock(content string, frontends []string, deny, watch bool) (string, error) {
	lines := stripFenced(strings.Split(content, "\n"), CrawlerBegin, CrawlerEnd)
	if !deny && !watch {
		return strings.Join(lines, "\n"), nil
	}
	return insertFenced(content, lines, frontends, crawlerLines(deny, watch), BlocklistEnd, GeoEnd)
}

// CrawlerRules reports what the rule in the config does.
func CrawlerRules(content string) (deny, watch bool) {
	in := false
	for _, l := range strings.Split(content, "\n") {
		switch {
		case strings.HasPrefix(strings.TrimSpace(l), "#") && !strings.Contains(l, CrawlerBegin) && !strings.Contains(l, CrawlerEnd):
		case strings.Contains(l, CrawlerBegin):
			in = true
		case strings.Contains(l, CrawlerEnd):
			in = false
		case in && strings.Contains(l, "http-request deny"):
			deny = true
		case in && strings.Contains(l, crawlerWatch):
			watch = true
		}
	}
	return deny, watch
}

// CrawlerMissing names the HTTP frontends that lack a rule the lists call for.
func CrawlerMissing(content string, frontends []string, deny, watch bool) []string {
	return missingIn(content, frontends, func(section string) bool {
		d, w := CrawlerRules(section)
		return (!deny || d) && (!watch || w)
	})
}

// missingIn names the frontends speaking HTTP whose section fails has.
func missingIn(content string, frontends []string, has func(section string) bool) []string {
	lines := strings.Split(content, "\n")
	var out []string
	for _, f := range frontends {
		start, end := frontendRange(lines, f)
		if start < 0 {
			continue
		}
		tcp := false
		for _, l := range lines[start+1 : end] {
			if fields := strings.Fields(l); len(fields) > 1 && fields[0] == "mode" && fields[1] == "tcp" {
				tcp = true
			}
		}
		if !tcp && !has(strings.Join(lines[start:end], "\n")) {
			out = append(out, f)
		}
	}
	return out
}
