package haproxylog

import (
	"bufio"
	"net/netip"
	"os"
	"strings"
	"time"
)

// ServedSince returns, per target, the latest request in the log at path that
// reached a server after the time given for that target. A request HAProxy
// answered itself (<NOSRV>: denied, redirected) is not served, and frontend
// skipFrontend is left out, as are clients exempt reports (may be nil).
//
// The log can be tens of megabytes, so only the client address of each line is
// read until it matches a target.
func ServedSince(path string, since map[netip.Prefix]time.Time, skipFrontend string, exempt func(netip.Addr) bool) (map[netip.Prefix]Line, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	lengths := map[int]bool{}
	for p := range since {
		lengths[p.Bits()] = true
	}
	out := map[netip.Prefix]Line{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		raw := sc.Text()
		addr, ok := clientAddr(raw)
		if !ok {
			continue
		}
		var parsed *Line
		for bits := range lengths {
			p, err := addr.Prefix(bits)
			if err != nil { // an IPv6 length on an IPv4 address
				continue
			}
			cut, wanted := since[p]
			if !wanted {
				continue
			}
			if parsed == nil {
				l := parseLine(raw)
				parsed = &l
			}
			l := *parsed
			if l.Server == "" || l.Server == "<NOSRV>" || strings.TrimSuffix(l.Frontend, "~") == skipFrontend {
				continue
			}
			if l.Time.After(cut) && !l.Time.Before(out[p].Time) {
				if exempt != nil && exempt(addr) {
					break
				}
				out[p] = l
			}
		}
	}
	return out, sc.Err()
}

// clientAddr reads the client address of an httplog line: the "address:port"
// right before the accept date.
func clientAddr(raw string) (netip.Addr, bool) {
	i := strings.Index(raw, " [")
	if i < 0 {
		return netip.Addr{}, false
	}
	head := raw[:i]
	head = head[strings.LastIndexByte(head, ' ')+1:]
	colon := strings.LastIndexByte(head, ':')
	if colon < 0 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(head[:colon])
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
