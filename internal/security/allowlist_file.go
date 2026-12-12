package security

import (
	"bufio"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// FileAllowlist reads the allowlist HAProxy itself enforces (one IP or CIDR
// per line, "#" comments), so the detectors and the Policy Engine agree with
// the proxy about who is exempt. Operators edit the file from the ACL page, so
// it is re-read whenever its modification time or size changes. A missing or
// unreadable file matches nothing, and a nil *FileAllowlist is valid.
type FileAllowlist struct {
	path string

	mu       sync.Mutex
	modTime  time.Time
	size     int64
	loaded   bool
	prefixes []netip.Prefix
}

// NewFileAllowlist returns an allowlist backed by the file at path.
func NewFileAllowlist(path string) *FileAllowlist { return &FileAllowlist{path: path} }

// Contains reports whether ip is on the list. IPv4-mapped IPv6 addresses
// match their IPv4 form; anything that is not an IP matches nothing.
func (a *FileAllowlist) Contains(ip string) bool {
	if a == nil {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	a.refresh()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range a.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (a *FileAllowlist) refresh() {
	st, err := os.Stat(a.path)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.prefixes, a.loaded = nil, false
		return
	}
	if a.loaded && st.ModTime().Equal(a.modTime) && st.Size() == a.size {
		return
	}
	f, err := os.Open(a.path)
	if err != nil {
		a.prefixes, a.loaded = nil, false
		return
	}
	defer f.Close()
	var prefixes []netip.Prefix
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if p, ok := parseAllowEntry(line); ok {
			prefixes = append(prefixes, p)
		}
	}
	a.prefixes, a.modTime, a.size, a.loaded = prefixes, st.ModTime(), st.Size(), true
}

// parseAllowEntry reads one line; a bad line is skipped, not fatal, because
// HAProxy tolerates what an operator typed and the detectors must not stop
// working over one typo. A /0 range is ignored: it would exempt everyone.
func parseAllowEntry(s string) (netip.Prefix, bool) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() == 0 {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}
