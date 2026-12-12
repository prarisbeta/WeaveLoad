package haproxycfg

import (
	"errors"
	"fmt"
	"strings"
)

// Markers that fence everything the GUI writes for the WAF, so it can be
// found again and removed cleanly. deploy/connect-waf.sh and deploy/waf-mode.sh
// write the same markers, so either way of connecting is read back the same.
const (
	WAFBegin    = "# haproxy-gui:waf begin"
	WAFEnd      = "# haproxy-gui:waf end"
	WAFDenyMark = "# haproxy-gui:waf deny"

	// WAFDenyBase fires only when the agent decided to deny, never for a
	// directly connected IP on the allowlist, and never on the agent's error
	// variable: a dead agent must let traffic through (fail-open), not answer
	// 500 for every site.
	WAFDenyBase = "{ var(txn.waf.action) -m str deny } !{ src -f /etc/haproxy/maps/allowlist_ip.lst }"

	wafIndent = "        "
)

// WAFDenyCond is the deny condition for every site; see WAFDenyCondition.
var WAFDenyCond = WAFDenyCondition(nil)

// WAFDenyCondition is WAFDenyBase extended for traffic that arrives through
// Cloudflare, where src is a Cloudflare address: such a request is exempt when
// the client address Cloudflare forwards is on the allowlist. The forwarded
// header is trusted only from Cloudflare's ranges, so a direct client cannot
// set it to slip past the WAF. hosts, when given, limits both branches to
// those Host names.
func WAFDenyCondition(hosts []string) string {
	only := ""
	if len(hosts) > 0 {
		only = " { hdr(host),lower,field(1,:) -m str " + strings.Join(hosts, " ") + " }"
	}
	return WAFDenyBase + " !{ src " + CloudflareCIDRs + " }" + only +
		" || " + WAFDenyBase + " !{ req.hdr_ip(CF-Connecting-IP) -f " + allowlistFile + " }" + only
}

// ErrWAFNotConnected is returned when blocking is asked for before the WAF
// has been connected to a frontend.
var ErrWAFNotConnected = errors.New("the WAF is not connected to HAProxy")

// WAFConnected reports whether the GUI's WAF block is in the config.
func WAFConnected(content string) bool { return strings.Contains(content, WAFBegin) }

// WAFBlocking reports whether the GUI's deny line is in the config.
func WAFBlocking(content string) bool { return strings.Contains(content, WAFDenyMark) }

// SetWAF connects frontend to the WAF agent (on) or removes everything the GUI
// added for it (off). frontLines are the lines for the frontend and backend is
// the top-level backend that reaches the agent; both come from the waf package
// so the page, the helper scripts and this edit agree on one text.
//
// It is idempotent: connecting twice changes nothing, and removing when
// nothing is connected returns the text untouched.
func SetWAF(content, frontend string, on bool, frontLines, backend string) (string, error) {
	if !on {
		return removeWAF(content), nil
	}
	if WAFConnected(content) {
		return content, nil
	}
	lines := strings.Split(content, "\n")
	start, end := frontendRange(lines, frontend)
	if start < 0 {
		return content, fmt.Errorf("no frontend %q found", frontend)
	}
	// Right before the routing lines, so the WAF runs ahead of use_backend.
	at := end
	for i := start + 1; i < end; i++ {
		if d := directive(lines[i]); d == "use_backend" || d == "default_backend" {
			at = i
			break
		}
	}
	block := []string{wafIndent + WAFBegin}
	for _, l := range strings.Split(strings.TrimRight(frontLines, "\n"), "\n") {
		block = append(block, wafIndent+strings.TrimSpace(l))
	}
	block = append(block, wafIndent+WAFEnd)

	out := append([]string{}, lines[:at]...)
	out = append(out, block...)
	out = append(out, lines[at:]...)
	text := strings.Join(out, "\n")

	if !hasBackend(text, "waf_agent") {
		text = strings.TrimRight(text, "\n") + "\n\n" + WAFBegin + "\n" + strings.TrimRight(backend, "\n") + "\n" + WAFEnd + "\n"
	}
	return text, nil
}

// SetWAFBlock adds (on) or removes the deny line inside the WAF block. hosts
// limits blocking to those Host names; empty means every site.
func SetWAFBlock(content string, on bool, hosts []string) (string, error) {
	lines := strings.Split(content, "\n")
	kept := lines[:0:0]
	for _, l := range lines {
		if !strings.Contains(l, WAFDenyMark) {
			kept = append(kept, l)
		}
	}
	if !on {
		return strings.Join(kept, "\n"), nil
	}
	if !WAFConnected(content) {
		return content, ErrWAFNotConnected
	}
	for _, h := range hosts {
		if !ValidDomain(h) {
			return content, fmt.Errorf("%q is not a valid domain name", h)
		}
	}
	cond := WAFDenyCondition(hosts)
	deny := wafIndent + "http-request deny deny_status 403 if " + cond + " " + WAFDenyMark
	for i, l := range kept {
		if strings.Contains(l, WAFEnd) {
			out := append([]string{}, kept[:i]...)
			out = append(out, deny)
			out = append(out, kept[i:]...)
			return strings.Join(out, "\n"), nil
		}
	}
	return content, ErrWAFNotConnected
}

// WAFBlockHosts returns the Host names blocking is limited to, or nil when it
// covers every site (or is off).
func WAFBlockHosts(content string) []string {
	for _, l := range strings.Split(content, "\n") {
		if !strings.Contains(l, WAFDenyMark) {
			continue
		}
		const marker = "-m str "
		i := strings.LastIndex(l, "{ hdr(host),lower,field(1,:) "+marker)
		if i < 0 {
			return nil
		}
		rest := l[i+len("{ hdr(host),lower,field(1,:) "+marker):]
		if j := strings.Index(rest, "}"); j >= 0 {
			return strings.Fields(rest[:j])
		}
	}
	return nil
}

// removeWAF drops every fenced block, and the blank line in front of a
// top-level one (the backend), which SetWAF added.
func removeWAF(content string) string {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	skip := false
	for _, l := range lines {
		switch {
		case strings.Contains(l, WAFBegin):
			skip = true
			if n := len(out); n > 0 && strings.TrimSpace(out[n-1]) == "" && strings.HasPrefix(l, "#") {
				out = out[:n-1]
			}
		case skip && strings.Contains(l, WAFEnd):
			skip = false
		case !skip:
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// frontendRange returns the line range [start, end) of a frontend section, or
// start=-1 when there is none. end stops before trailing blank lines.
func frontendRange(lines []string, name string) (int, int) {
	start := -1
	for i, l := range lines {
		kind, ok := sectionHeader(l)
		if !ok {
			continue
		}
		if start >= 0 {
			return start, trimBlankEnd(lines, start, i)
		}
		if f := strings.Fields(l); kind == "frontend" && len(f) > 1 && f[1] == name {
			start = i
		}
	}
	if start >= 0 {
		return start, trimBlankEnd(lines, start, len(lines))
	}
	return -1, -1
}

func trimBlankEnd(lines []string, start, end int) int {
	for end > start+1 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	return end
}

func hasBackend(content, name string) bool {
	for _, l := range strings.Split(content, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "backend" && f[1] == name && !strings.HasPrefix(l, "#") {
			return true
		}
	}
	return false
}
