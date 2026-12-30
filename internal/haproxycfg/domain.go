package haproxycfg

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ValidDomain reports whether s is a host name HAProxy can route on: letters,
// digits and hyphens in dot-separated labels of at most 63 characters, 253 in
// all, no label starting or ending with a hyphen, and at least two labels.
// Callers lower-case first; this does not accept upper case.
func ValidDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func isDomainChar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '.' || b == '-'
}

// replaceToken swaps every whole-token occurrence of old in line for repl and
// returns how many it replaced. "Whole" means the characters on either side
// are not part of a host name, so replacing "a.id" leaves "xa.id", "a.id.org"
// and "cdn.a.id" alone.
func replaceToken(line, old, repl string) (string, int) {
	if old == "" {
		return line, 0
	}
	var b strings.Builder
	n, from := 0, 0
	for {
		i := strings.Index(line[from:], old)
		if i < 0 {
			break
		}
		i += from
		end := i + len(old)
		before := i == 0 || !isDomainChar(line[i-1])
		after := end == len(line) || !isDomainChar(line[end])
		b.WriteString(line[from:i])
		if before && after {
			b.WriteString(repl)
			n++
		} else {
			b.WriteString(old)
		}
		from = end
	}
	b.WriteString(line[from:])
	return b.String(), n
}

// poolBodyRange returns the line indexes of the pool's body (the lines after
// its header up to its last non-blank, non-comment line).
func poolBodyRange(content, pool string) ([]string, int, int, bool) {
	p, ok := Parse(content).Pool(pool)
	if !ok {
		return nil, 0, 0, false
	}
	lines := strings.Split(content, "\n")
	return lines, p.headerLine + 1, p.lastBodyLine, true
}

// domainTokens pulls the host names out of one body line: the Host header of
// an http-check, the SNI sent to a server and the name checked by "check-sni".
func domainTokens(line string) []string {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return nil
	}
	f := strings.Fields(t)
	var out []string
	for i, w := range f {
		switch {
		case w == "Host" && i > 0 && f[i-1] == "hdr" && i+1 < len(f):
			out = append(out, f[i+1])
		case w == "check-sni" && i+1 < len(f):
			out = append(out, f[i+1])
		case strings.HasPrefix(w, "sni") && i+1 < len(f) && strings.HasPrefix(f[i+1], "str("):
			out = append(out, strings.TrimSuffix(strings.TrimPrefix(f[i+1], "str("), ")"))
		}
	}
	return out
}

// PoolDomains lists the host names the pool's health checks and SSL
// connections use, sorted. They are what has to be renamed together with the
// routing entries when a site changes its domain.
func PoolDomains(content, pool string) []string {
	lines, start, end, ok := poolBodyRange(content, pool)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for i := start; i <= end && i < len(lines); i++ {
		for _, d := range domainTokens(lines[i]) {
			seen[d] = true
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// DomainChange is one config line a rename rewrites.
type DomainChange struct {
	Pool   string
	Before string
	After  string
}

// SetPoolDomain renames old to repl inside the pool's own section, in the
// health-check Host header, the "sni str(...)" and the "check-sni" tokens,
// and nowhere else. It returns the new text and the lines it rewrote; no
// match means the text is returned unchanged with no changes.
func SetPoolDomain(content, pool, old, repl string) (string, []DomainChange, error) {
	lines, start, end, ok := poolBodyRange(content, pool)
	if !ok {
		return "", nil, fmt.Errorf("kelompok %q tidak ditemukan di konfigurasi", pool)
	}
	var changes []DomainChange
	for i := start; i <= end && i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" || strings.HasPrefix(t, "#") || len(domainTokens(lines[i])) == 0 {
			continue
		}
		if next, n := replaceToken(lines[i], old, repl); n > 0 {
			changes = append(changes, DomainChange{Pool: pool, Before: strings.TrimSpace(lines[i]), After: strings.TrimSpace(next)})
			lines[i] = next
		}
	}
	out := strings.Join(lines, "\n")
	// The cache's domain filter would otherwise keep matching only the old name.
	if s, ok := CacheOf(content, pool); ok {
		if i := slices.Index(s.Domains, strings.ToLower(old)); i >= 0 {
			before := strings.Join(s.Domains, " ")
			s.Domains[i] = repl
			next, err := SetCache(out, pool, s)
			if err != nil {
				return "", nil, err
			}
			after, _ := CacheOf(next, pool)
			out = next
			changes = append(changes, DomainChange{Pool: pool, Before: "domain cache: " + before, After: "domain cache: " + strings.Join(after.Domains, " ")})
		}
	}
	if len(changes) == 0 {
		return content, nil, nil
	}
	return out, changes, nil
}
