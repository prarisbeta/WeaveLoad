package haproxycfg

import "strings"

// ServerStateFile is where the apply and restart helpers dump "show servers
// state" just before HAProxy is reloaded or restarted. It sits outside the
// chroot on purpose (see deploy/haproxy-gui-apply.sh); HAProxy reads it
// before entering the chroot.
const ServerStateFile = "/var/lib/haproxy-gui-state/server-state"

const (
	stateFileDirective = "server-state-file"
	stateLoadDirective = "load-server-state-from-file"
	stateLoadValue     = "global"
)

// sectionHeader reports the section keyword when line starts a top-level
// section ("global", "defaults", "backend x", ...). Section headers start in
// the first column; anything indented belongs to the section above.
func sectionHeader(line string) (string, bool) {
	if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
		return "", false
	}
	f := strings.Fields(line)
	if len(f) == 0 || !sectionKeywords[f[0]] {
		return "", false
	}
	return f[0], true
}

// directive returns the first word of an indented config line, or "".
func directive(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 || strings.HasPrefix(f[0], "#") {
		return ""
	}
	return f[0]
}

// HasServerStatePersistence reports whether a reload will bring back the
// MAINT/DRAIN/weight state set from the GUI: "global" must name the state
// file the helpers write, and every "defaults" section must load it.
func HasServerStatePersistence(content string) bool {
	_, changed := EnsureServerStatePersistence(content)
	return !changed
}

// EnsureServerStatePersistence adds, or corrects, the two directives that
// make a reload keep servers disabled from the GUI:
//
//	global:    server-state-file <ServerStateFile>
//	defaults:  load-server-state-from-file global
//
// Without them every reload and restart silently re-enables each server that
// an operator switched off at runtime, because the runtime socket only
// changes memory. It is idempotent, leaves everything else byte-for-byte
// alone, and reports whether it changed anything.
func EnsureServerStatePersistence(content string) (string, bool) {
	lines := strings.Split(content, "\n")
	changed := false

	// Walk the sections once, remembering where each one starts and ends.
	type span struct{ start, end int } // end is exclusive
	var globals, defaults []span
	cur, curKind := -1, ""
	flush := func(end int) {
		if cur < 0 {
			return
		}
		switch curKind {
		case "global":
			globals = append(globals, span{cur, end})
		case "defaults":
			defaults = append(defaults, span{cur, end})
		}
	}
	for i, l := range lines {
		if kind, ok := sectionHeader(l); ok {
			flush(i)
			cur, curKind = i, kind
		}
	}
	flush(len(lines))

	type edit struct {
		at    int    // index to insert before, or replace
		text  string // new line
		erase bool   // replace lines[at] instead of inserting
	}
	var edits []edit

	// global: the state file path must be the one the helpers write.
	if len(globals) > 0 {
		g := globals[0]
		found := false
		for i := g.start + 1; i < g.end; i++ {
			if directive(lines[i]) != stateFileDirective {
				continue
			}
			found = true
			if f := strings.Fields(lines[i]); len(f) < 2 || f[1] != ServerStateFile {
				edits = append(edits, edit{at: i, text: indentOf(lines[i]) + stateFileDirective + " " + ServerStateFile, erase: true})
			}
		}
		if !found {
			edits = append(edits, edit{at: g.start + 1, text: "        " + stateFileDirective + " " + ServerStateFile})
		}
	}

	// defaults: every section loads the global state file.
	for _, d := range defaults {
		found := false
		for i := d.start + 1; i < d.end; i++ {
			if directive(lines[i]) != stateLoadDirective {
				continue
			}
			found = true
			if f := strings.Fields(lines[i]); len(f) < 2 || f[1] != stateLoadValue {
				edits = append(edits, edit{at: i, text: indentOf(lines[i]) + stateLoadDirective + " " + stateLoadValue, erase: true})
			}
		}
		if !found {
			edits = append(edits, edit{at: d.start + 1, text: "        " + stateLoadDirective + " " + stateLoadValue})
		}
	}

	if len(edits) == 0 {
		return content, false
	}
	changed = true

	// Apply from the bottom up so earlier indexes stay valid.
	for i := len(edits) - 1; i >= 0; i-- {
		e := edits[i]
		if e.erase {
			lines[e.at] = e.text
			continue
		}
		lines = append(lines[:e.at], append([]string{e.text}, lines[e.at:]...)...)
	}
	return strings.Join(lines, "\n"), changed
}

func indentOf(line string) string {
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}
