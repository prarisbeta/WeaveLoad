package haproxycfg

import (
	"fmt"
	"strings"
)

// Markers that fence the deny rule the GUI writes into public frontends, so it
// can be found again, replaced and removed cleanly.
const (
	BlocklistBegin = "# haproxy-gui:blocklist begin"
	BlocklistEnd   = "# haproxy-gui:blocklist end"

	blocklistFile = "/etc/haproxy/maps/blocklist_ip.lst"
	allowlistFile = "/etc/haproxy/maps/allowlist_ip.lst"
)

// blocklistLines is the fenced block. Clients behind Cloudflare reach HAProxy
// from a Cloudflare address, so for them the address to check is the
// CF-Connecting-IP header (trusted only when the connection comes from a
// Cloudflare range); everyone else is checked on the connection address. IPs
// on the allowlist are never denied.
func blocklistLines(indent string) []string {
	return []string{
		indent + BlocklistBegin,
		indent + "acl gui_cf src " + CloudflareCIDRs,
		indent + "http-request deny deny_status 403 if { src -f " + blocklistFile + " } !gui_cf !{ src -f " + allowlistFile + " }",
		indent + "http-request deny deny_status 403 if gui_cf { req.hdr_ip(CF-Connecting-IP) -f " + blocklistFile + " } !{ req.hdr_ip(CF-Connecting-IP) -f " + allowlistFile + " }",
		indent + BlocklistEnd,
	}
}

// BlocklistEnforced reports which of the given frontends have the GUI's
// blocklist rule. Frontends that do not exist are left out of the result.
func BlocklistEnforced(content string, frontends []string) map[string]bool {
	lines := strings.Split(content, "\n")
	out := map[string]bool{}
	for _, f := range frontends {
		start, end := frontendRange(lines, f)
		if start < 0 {
			continue
		}
		out[f] = strings.Contains(strings.Join(lines[start:end], "\n"), BlocklistBegin)
	}
	return out
}

// EnsureBlocklistDeny puts the blocklist deny rule into every named frontend
// that speaks HTTP and does not have it yet, right before the routing lines so
// a blocked client is refused before any backend is chosen. It returns the
// names it changed. Idempotent: frontends that already have the rule are left
// alone. A named frontend that does not exist is an error; one in mode tcp is
// skipped because it cannot carry http-request rules.
func EnsureBlocklistDeny(content string, frontends []string) (string, []string, error) {
	text := content
	var changed []string
	for _, f := range frontends {
		lines := strings.Split(text, "\n")
		start, end := frontendRange(lines, f)
		if start < 0 {
			return content, nil, fmt.Errorf("no frontend %q found", f)
		}
		if strings.Contains(strings.Join(lines[start:end], "\n"), BlocklistBegin) {
			continue
		}
		at := end
		tcp := false
		for i := start + 1; i < end; i++ {
			fl := strings.Fields(lines[i])
			if len(fl) >= 2 && fl[0] == "mode" && fl[1] == "tcp" {
				tcp = true
			}
			if d := directive(lines[i]); at == end && (d == "use_backend" || d == "default_backend") {
				at = i
			}
		}
		if tcp {
			continue
		}
		block := blocklistLines("        ")
		out := append([]string{}, lines[:at]...)
		out = append(out, block...)
		out = append(out, lines[at:]...)
		text = strings.Join(out, "\n")
		changed = append(changed, f)
	}
	return text, changed, nil
}

// RemoveBlocklistDeny drops every fenced blocklist block.
func RemoveBlocklistDeny(content string) string {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	skip := false
	for _, l := range lines {
		switch {
		case strings.Contains(l, BlocklistBegin):
			skip = true
		case skip && strings.Contains(l, BlocklistEnd):
			skip = false
		case !skip:
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
