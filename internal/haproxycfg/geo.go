package haproxycfg

import (
	"fmt"
	"slices"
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
		// Certificate authorities validate from anywhere, so ACME stays open.
		return "{ " + sample + " -f " + GeoFile + " } !{ " + sample + " -f " + allowlistFile + " } !{ path_beg /.well-known/acme-challenge/ }"
	}
	return []string{
		GeoBegin,
		"acl gui_geo_cf src " + CloudflareCIDRs,
		"http-request " + action + " if !gui_geo_cf " + match("src"),
		"http-request " + action + " if gui_geo_cf " + match("req.hdr_ip(CF-Connecting-IP)"),
		GeoEnd,
	}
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
