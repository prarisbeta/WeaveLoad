package haproxycfg

import (
	"fmt"
	"strings"
)

// Markers that fence the two blocks the block probe needs in a frontend: a
// private listener at the top, and the answer for requests that got past the
// blocklist rule.
const (
	ProbeBegin       = "# haproxy-gui:probe begin"
	ProbeEnd         = "# haproxy-gui:probe end"
	ProbeAnswerBegin = "# haproxy-gui:probe-answer begin"
	ProbeAnswerEnd   = "# haproxy-gui:probe-answer end"
)

// ProbeState says which of the blocks a block test needs a frontend has.
type ProbeState struct{ Blocklist, Probe bool }

// ProbeSocket is the unix socket the probe listener of a frontend binds.
func ProbeSocket(frontend string) string {
	return "/var/lib/haproxy/gui-probe-" + frontend + ".sock"
}

// probeLines is the listener block. accept-proxy lets the GUI name the source
// address, so the socket is limited to root and the haproxy group. Probe
// requests are kept out of the log: they would count as refused visitors.
func probeLines(indent, frontend string) []string {
	return []string{
		indent + ProbeBegin,
		indent + "bind unix@" + ProbeSocket(frontend) + " accept-proxy name gui_probe user root group haproxy mode 660",
		indent + "http-request set-log-level silent if { so_name gui_probe }",
		indent + ProbeEnd,
	}
}

func probeAnswerLines(indent string) []string {
	return []string{
		indent + ProbeAnswerBegin,
		indent + "http-request return status 204 if { so_name gui_probe }",
		indent + ProbeAnswerEnd,
	}
}

// EnsureProbe puts the probe listener and its answer into every named HTTP
// frontend and returns the names it changed. A half-installed probe is
// repaired. It refuses, changing nothing, when a frontend is missing or has no
// blocklist rule: without that rule there is nothing to prove. Frontends in
// mode tcp are skipped, as EnsureBlocklistDeny does.
func EnsureProbe(content string, frontends []string) (string, []string, error) {
	text := content
	var changed []string
	for _, f := range frontends {
		lines := strings.Split(text, "\n")
		start, end := frontendRange(lines, f)
		if start < 0 {
			return content, nil, fmt.Errorf("no frontend %q found", f)
		}
		if isTCP(lines[start:end]) {
			continue
		}
		section := stripProbe(lines[start:end])
		at := -1
		for i, l := range section {
			if strings.Contains(l, BlocklistEnd) {
				at = i + 1
				break
			}
		}
		if at < 0 {
			return content, nil, fmt.Errorf("frontend %q has no blocklist rule yet", f)
		}
		const indent = "        "
		out := append([]string{}, lines[:start+1]...)
		out = append(out, probeLines(indent, f)...)
		out = append(out, section[1:at]...)
		out = append(out, probeAnswerLines(indent)...)
		out = append(out, section[at:]...)
		out = append(out, lines[end:]...)
		if next := strings.Join(out, "\n"); next != text {
			text = next
			changed = append(changed, f)
		}
	}
	return text, changed, nil
}

// RemoveProbe drops every probe block.
func RemoveProbe(content string) string {
	return strings.Join(stripProbe(strings.Split(content, "\n")), "\n")
}

// ProbeStates reports what each existing frontend carries. Frontends that do
// not exist are left out; the probe counts only when both blocks are there.
func ProbeStates(content string, frontends []string) map[string]ProbeState {
	lines := strings.Split(content, "\n")
	out := map[string]ProbeState{}
	for _, f := range frontends {
		start, end := frontendRange(lines, f)
		if start < 0 {
			continue
		}
		section := strings.Join(lines[start:end], "\n")
		out[f] = ProbeState{
			Blocklist: strings.Contains(section, BlocklistBegin),
			Probe:     strings.Contains(section, ProbeBegin) && strings.Contains(section, ProbeAnswerBegin),
		}
	}
	return out
}

func isTCP(section []string) bool {
	for _, l := range section {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "mode" && f[1] == "tcp" {
			return true
		}
	}
	return false
}

func stripProbe(lines []string) []string {
	return stripFenced(stripFenced(lines, ProbeBegin, ProbeEnd), ProbeAnswerBegin, ProbeAnswerEnd)
}

// stripFenced returns lines without the blocks between begin and end.
func stripFenced(lines []string, begin, end string) []string {
	out := make([]string, 0, len(lines))
	skip := false
	for _, l := range lines {
		switch {
		case strings.Contains(l, begin):
			skip = true
		case skip && strings.Contains(l, end):
			skip = false
		case !skip:
			out = append(out, l)
		}
	}
	return out
}
