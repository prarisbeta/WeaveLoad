package haproxycfg

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Markers that fence the country and network rule in public frontends.
const (
	GeoBegin = "# haproxy-gui:geo begin"
	GeoEnd   = "# haproxy-gui:geo end"

	// GeoFile lists the ranges, one CIDR per line.
	GeoFile = "/etc/haproxy/maps/geo_block.lst"

	geoWatch = "set-var(txn.gui_layer) str(geolog)"
)

// geoLines is the fenced block. As with the blocklist, a request that comes
// through Cloudflare is judged by CF-Connecting-IP and any other by its
// source address. In log mode it only marks the request.
func geoLines(mode string) []string {
	action := "deny deny_status 403"
	if mode == "log" {
		action = geoWatch
	}
	match := func(sample string) string {
		return "{ " + sample + " -f " + GeoFile + " } !{ " + sample + " -f " + allowlistFile + " } " + notACME
	}
	out := append([]string{GeoBegin, "acl gui_geo_cf src " + CloudflareCIDRs}, acmeLines...)
	return append(out,
		"http-request "+action+" if !gui_geo_cf "+match("src"),
		"http-request "+action+" if gui_geo_cf "+match("req.hdr_ip(CF-Connecting-IP)"),
		GeoEnd)
}

// SetGeoBlock puts the rule into every named frontend that speaks HTTP, after
// the blocklist and before the routing lines. Mode "off" removes it.
func SetGeoBlock(content string, frontends []string, mode string) (string, error) {
	switch mode {
	case "off", "log", "deny":
	default:
		return content, fmt.Errorf("unknown geo mode %q", mode)
	}
	lines := stripFenced(strings.Split(content, "\n"), GeoBegin, GeoEnd)
	if mode == "off" {
		return strings.Join(lines, "\n"), nil
	}
	return insertFenced(content, lines, frontends, geoLines(mode), BlocklistEnd)
}

// insertFenced puts block into every named frontend that speaks HTTP: after
// the last of the after markers, else before the routing lines. content is
// what lines came from and what is returned on error.
func insertFenced(content string, lines, frontends, block []string, after ...string) (string, error) {
	eol := ""
	if strings.Contains(content, "\r\n") {
		eol = "\r"
	}
	for _, f := range frontends {
		start, end := frontendRange(lines, f)
		if start < 0 {
			return content, fmt.Errorf("no frontend %q found", f)
		}
		at, route, tcp := -1, -1, false
		for i := start + 1; i < end; i++ {
			fields := strings.Fields(lines[i])
			if len(fields) > 1 && fields[0] == "mode" && fields[1] == "tcp" {
				tcp = true
			}
			if slices.ContainsFunc(after, func(m string) bool { return strings.Contains(lines[i], m) }) {
				at = i + 1
			}
			if d := directive(lines[i]); route < 0 && (d == "use_backend" || d == "default_backend") {
				route = i
			}
		}
		if tcp {
			continue
		}
		if at < 0 {
			at = route
		}
		if at < 0 {
			for at = end; at > start+1 && strings.TrimSpace(lines[at-1]) == ""; at-- {
			}
		}
		out := append([]string{}, lines[:at]...)
		for _, l := range block {
			out = append(out, "        "+l+eol)
		}
		lines = append(out, lines[at:]...)
	}
	return strings.Join(lines, "\n"), nil
}

// GeoMode reports what the rule in the config does: "off", "log" or "deny".
func GeoMode(content string) string {
	in, mode := false, "off"
	for _, l := range strings.Split(content, "\n") {
		switch {
		case strings.Contains(l, GeoBegin):
			in = true
		case strings.Contains(l, GeoEnd):
			in = false
		case in && strings.Contains(l, "http-request deny"):
			return "deny"
		case in && strings.Contains(l, geoWatch):
			mode = "log"
		}
	}
	return mode
}

// GeoRule is one country or network rule as the config needs it.
type GeoRule struct {
	ID     int      `json:"id"`
	Action string   `json:"action"`          // "deny" or "log"
	Match  string   `json:"match"`           // "list", or "rest" for every other client
	Pools  []string `json:"pools,omitempty"` // empty means all pools
	File   string   `json:"-"`               // ranges of a "list" rule
}

// geoBlockOf is the fenced block of the rules of one section, nil without any.
// rest comes first and deny last, so the later mark wins and deny beats log.
func geoBlockOf(rules []GeoRule) []string {
	if len(rules) == 0 {
		return nil
	}
	rank := func(r GeoRule) int {
		switch {
		case r.Match == "rest":
			return 0
		case r.Action == "log":
			return 1
		}
		return 2
	}
	rules = slices.Clone(rules)
	slices.SortStableFunc(rules, func(a, b GeoRule) int { return rank(a) - rank(b) })
	out := append([]string{GeoBegin, "acl gui_geo_cf src " + CloudflareCIDRs}, acmeLines...)
	for _, r := range rules {
		action := "deny deny_status 403"
		if r.Action == "log" {
			action = geoWatch
		}
		out = append(out, fmt.Sprintf("%s%d", geoRuleMark, r.ID))
		for _, c := range [2][2]string{{"!gui_geo_cf", "src"}, {"gui_geo_cf", "req.hdr_ip(CF-Connecting-IP)"}} {
			cond := "!{ " + c[1] + " -f " + allowlistFile + " } " + notACME
			if r.Match == "list" {
				cond = "{ " + c[1] + " -f " + r.File + " } " + cond
			}
			out = append(out, "http-request "+action+" if "+c[0]+" "+cond)
		}
	}
	return append(out, GeoEnd)
}

const geoRuleMark = "# geo rule "

// SetGeoRules rewrites every geo block: rules for all pools go into the named
// frontends, the others to the top of their pool's section. A pool that is gone
// or may not have rules is skipped.
func SetGeoRules(content string, frontends []string, rules []GeoRule) (string, error) {
	var all []GeoRule
	byPool := map[string][]GeoRule{}
	for _, r := range rules {
		if (r.Action != "deny" && r.Action != "log") || (r.Match != "list" && r.Match != "rest") || (r.Match == "rest" && r.Action != "log") {
			return content, fmt.Errorf("unknown geo rule %d: %s %s", r.ID, r.Action, r.Match)
		}
		if len(r.Pools) == 0 {
			all = append(all, r)
		}
		for _, p := range r.Pools {
			byPool[p] = append(byPool[p], r)
		}
	}
	lines := stripFenced(strings.Split(content, "\n"), GeoBegin, GeoEnd)
	if block := geoBlockOf(all); block != nil {
		out, err := insertFenced(content, lines, frontends, block, BlocklistEnd)
		if err != nil {
			return content, err
		}
		lines = strings.Split(out, "\n")
	}
	eol := ""
	if strings.Contains(content, "\r\n") {
		eol = "\r"
	}
	for _, pool := range GeoPools(content, frontends) {
		block := geoBlockOf(byPool[pool])
		if block == nil {
			continue
		}
		at := geoPoolPosition(lines, pool)
		out := slices.Clone(lines[:at])
		for _, l := range block {
			out = append(out, "        "+l+eol)
		}
		lines = append(out, lines[at:]...)
	}
	return strings.Join(lines, "\n"), nil
}

// geoPoolPosition is the line a pool's block goes before: the first line that
// could answer or hand on the request. The rate limit block counts from its
// marker, so nothing may land inside it.
func geoPoolPosition(lines []string, pool string) int {
	in := false
	for i, l := range lines {
		if kind, ok := sectionHeader(strings.TrimRight(l, "\r")); ok {
			if in {
				return i
			}
			f := strings.Fields(l)
			in = (kind == "backend" || kind == "listen") && len(f) > 1 && f[1] == pool
			continue
		}
		if !in {
			continue
		}
		if rateLimitMarkerRE.MatchString(strings.TrimSpace(l)) {
			return i
		}
		switch directive(l) {
		case "http-request", "http-response", "filter", "server", "server-template":
			return i
		}
	}
	return len(lines)
}

// GeoPools lists the pools that may have their own rules: HTTP mode, with a
// server, and not one that only a non-public frontend (the GUI) uses.
func GeoPools(content string, frontends []string) []string {
	public, private := map[string]bool{}, map[string]bool{}
	var names []string
	servers := map[string]bool{}
	kind, name := "", ""
	for _, l := range strings.Split(content, "\n") {
		f := strings.Fields(l)
		if k, ok := sectionHeader(strings.TrimRight(l, "\r")); ok {
			kind, name = k, ""
			if len(f) > 1 {
				name = f[1]
			}
			if k == "backend" || k == "listen" {
				names = append(names, name)
			}
			continue
		}
		switch d := directive(l); {
		case kind == "frontend" && (d == "use_backend" || d == "default_backend") && len(f) > 1:
			if slices.Contains(frontends, name) {
				public[f[1]] = true
			} else {
				private[f[1]] = true
			}
		case d == "server" || d == "server-template":
			servers[name] = true
		}
	}
	var out []string
	for _, n := range names {
		if servers[n] && sectionMode(content, n) == "http" && (public[n] || !private[n]) {
			out = append(out, n)
		}
	}
	return out
}

// GeoApplied maps each rule in the config to the sections that carry it.
func GeoApplied(content string) map[int][]string {
	out := map[int][]string{}
	name, in := "", false
	for _, l := range strings.Split(content, "\n") {
		if _, ok := sectionHeader(strings.TrimRight(l, "\r")); ok {
			name, in = "", false
			if f := strings.Fields(l); len(f) > 1 {
				name = f[1]
			}
			continue
		}
		switch {
		case strings.Contains(l, GeoBegin):
			in = true
		case strings.Contains(l, GeoEnd):
			in = false
		case in:
			if rest, ok := strings.CutPrefix(strings.TrimSpace(l), geoRuleMark); ok {
				if id, err := strconv.Atoi(rest); err == nil {
					out[id] = append(out[id], name)
				}
			}
		}
	}
	return out
}
