package haproxycfg

import (
	"fmt"
	"strings"

	"haproxy-gui/internal/security/crawler"
)

// Markers that fence the trap block inside a frontend and the crawler
// counter table at the end of the file, so both can be found and removed.
const (
	TrapBegin       = "# haproxy-gui:traps begin"
	TrapEnd         = "# haproxy-gui:traps end"
	CrawlTableBegin = "# haproxy-gui:crawl-table begin"
	CrawlTableEnd   = "# haproxy-gui:crawl-table end"

	// CrawlTable is the backend that only holds the per-IP request counter
	// for crawler limiting. HAProxy allows one stick-table per proxy, and the
	// rate limit already uses the frontend's, so the counter lives here.
	CrawlTable = "gui_crawl_tbl"
)

// AI crawler policies.
const (
	CrawlerAllow = "allow" // let crawlers through unchanged
	CrawlerLimit = "limit" // allow up to CrawlerPerMin requests per minute per IP
	CrawlerBlock = "block" // refuse every request claiming a known AI crawler
)

// DefaultTrapPaths are the URL prefixes no legitimate client requests. They
// mirror the security engine's TrapPaths default; keep the two in step.
var DefaultTrapPaths = []string{
	"/.env", "/.git/", "/.aws/", "/.ssh/", "/.svn/",
	"/.ds_store", "/.htpasswd", "/wp-config.php.bak",
}

// TrapConfig controls the trap paths and the AI crawler policy.
type TrapConfig struct {
	Paths         []string // answered with 404 and logged so the engine can raise trap_hit
	CrawlerPolicy string   // CrawlerAllow, CrawlerLimit or CrawlerBlock
	CrawlerPerMin int      // requests per minute per IP under CrawlerLimit
}

// DefaultTrapConfig returns the default trap paths with crawlers limited to
// 30 requests per minute per IP.
func DefaultTrapConfig() TrapConfig {
	return TrapConfig{
		Paths:         append([]string(nil), DefaultTrapPaths...),
		CrawlerPolicy: CrawlerLimit,
		CrawlerPerMin: 30,
	}
}

// Validate rejects values that would break the generated HAProxy lines.
func (c TrapConfig) Validate() error {
	for _, p := range c.Paths {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\"'#{}|\\") {
			return fmt.Errorf("trap path %q must start with / and hold no spaces or quotes", p)
		}
	}
	switch c.CrawlerPolicy {
	case CrawlerAllow, CrawlerBlock:
	case CrawlerLimit:
		if c.CrawlerPerMin < 1 || c.CrawlerPerMin > 100000 {
			return fmt.Errorf("crawler limit %d per minute is out of range 1-100000", c.CrawlerPerMin)
		}
	default:
		return fmt.Errorf("unknown crawler policy %q", c.CrawlerPolicy)
	}
	return nil
}

// TrapLines is the fenced block for one frontend. It must sit before the
// rules that route the request, which SetTraps guarantees by inserting it
// right after the frontend line.
func TrapLines(cfg TrapConfig, indent string) ([]string, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	out := []string{
		indent + TrapBegin,
		indent + "acl gui_trap path_beg -i " + strings.Join(cfg.Paths, " "),
		indent + `http-request return status 404 content-type text/plain string "Not Found" if gui_trap`,
	}
	if cfg.CrawlerPolicy != CrawlerAllow {
		out = append(out, indent+"acl gui_ai_crawler hdr_sub(User-Agent) -i "+strings.Join(crawlerTokens(), " "))
	}
	switch cfg.CrawlerPolicy {
	case CrawlerBlock:
		out = append(out, indent+"http-request deny deny_status 403 if gui_ai_crawler")
	case CrawlerLimit:
		out = append(out,
			indent+"http-request track-sc1 src table "+CrawlTable+" if gui_ai_crawler",
			indent+fmt.Sprintf("http-request deny deny_status 429 if gui_ai_crawler { sc1_http_req_rate(%s) gt %d }", CrawlTable, cfg.CrawlerPerMin),
		)
	}
	return append(out, indent+TrapEnd), nil
}

func crawlerTokens() []string {
	var out []string
	for _, c := range crawler.Known() {
		out = append(out, c.UAToken)
	}
	return out
}

// TrapsEnabled reports which of the given frontends carry the trap block.
// Frontends that do not exist are left out.
func TrapsEnabled(content string, frontends []string) map[string]bool {
	lines := strings.Split(content, "\n")
	out := map[string]bool{}
	for _, f := range frontends {
		start, end := frontendRange(lines, f)
		if start < 0 {
			continue
		}
		out[f] = strings.Contains(strings.Join(lines[start:end], "\n"), TrapBegin)
	}
	return out
}

// SetTraps adds (on) or removes (off) the trap block in each named frontend
// and returns the names it changed. It is idempotent. The block goes right
// after the frontend line so it runs before the routing rules. The crawler
// counter table is kept only while some frontend carries the block and the
// policy is CrawlerLimit. A named frontend that does not exist is an error.
func SetTraps(content string, frontends []string, on bool, cfg TrapConfig) (string, []string, error) {
	if on {
		if err := cfg.Validate(); err != nil {
			return content, nil, err
		}
	}
	text := content
	var changed []string
	for _, f := range frontends {
		lines := strings.Split(text, "\n")
		start, end := frontendRange(lines, f)
		if start < 0 {
			return content, nil, fmt.Errorf("no frontend %q found", f)
		}
		has := strings.Contains(strings.Join(lines[start:end], "\n"), TrapBegin)
		switch {
		case on && has, !on && !has:
			continue
		case !on:
			text = strings.Join(removeRange(lines, start, end, TrapBegin, TrapEnd), "\n")
		default:
			indent := lines[start][:len(lines[start])-len(strings.TrimLeft(lines[start], " \t"))] + "    "
			block, err := TrapLines(cfg, indent)
			if err != nil {
				return content, nil, err
			}
			out := append([]string{}, lines[:start+1]...)
			out = append(out, block...)
			out = append(out, lines[start+1:]...)
			text = strings.Join(out, "\n")
		}
		changed = append(changed, f)
	}
	want := strings.Contains(text, TrapBegin) && cfg.CrawlerPolicy == CrawlerLimit
	return syncCrawlTable(text, want), changed, nil
}

// syncCrawlTable adds or removes the fenced counter backend at the end of
// the file.
func syncCrawlTable(text string, want bool) string {
	has := strings.Contains(text, CrawlTableBegin)
	switch {
	case want && !has:
		block := []string{
			CrawlTableBegin,
			"backend " + CrawlTable,
			"    stick-table type ip size 100k expire 10m store http_req_rate(1m)",
			CrawlTableEnd,
		}
		return strings.TrimRight(text, "\n") + "\n\n" + strings.Join(block, "\n") + "\n"
	case !want && has:
		lines := strings.Split(text, "\n")
		start, end := -1, -1
		for i, l := range lines {
			if start < 0 && strings.Contains(l, CrawlTableBegin) {
				start = i
			}
			if start >= 0 && strings.Contains(l, CrawlTableEnd) {
				end = i + 1
				break
			}
		}
		if start < 0 || end < 0 {
			return text
		}
		return strings.Join(append(append([]string{}, lines[:start]...), lines[end:]...), "\n")
	}
	return text
}

// removeRange drops the lines between begin and end markers inside [start,end).
func removeRange(lines []string, start, end int, begin, finish string) []string {
	out := make([]string, 0, len(lines))
	skip := false
	for i, l := range lines {
		in := i >= start && i < end
		switch {
		case in && strings.Contains(l, begin):
			skip = true
		case skip && strings.Contains(l, finish):
			skip = false
		case !skip:
			out = append(out, l)
		}
	}
	return out
}
