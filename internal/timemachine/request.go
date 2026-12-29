// Package timemachine replays old access logs against a rule that is not in
// force, to show whom it would have refused. It never talks to HAProxy.
package timemachine

import (
	"net/netip"
	"sort"
	"strings"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/haproxylog"
)

// Request is the little of a log line a simulation keeps in memory; two
// million of them have to fit.
type Request struct {
	At     int64      // accept time, Unix milliseconds
	IP     netip.Addr // the visitor; invalid when Cloudflare did not say
	Conn   [4]byte    // the connection address, zero when it is not IPv4
	Status uint16
	Static bool
	NoSrv  bool // refused before reaching a server
}

var cloudflare = func() []netip.Prefix {
	var out []netip.Prefix
	for _, c := range strings.Fields(haproxycfg.CloudflareCIDRs) {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

var staticSuffixes = strings.Fields(haproxycfg.StaticExtensions)

func contains(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// FromLine turns a log line into a request. It reports false when the visitor
// is unknown: no client, or through Cloudflare without the forwarded address.
// The request is still usable for a limit on the connection address when its At
// is set.
func FromLine(l haproxylog.Line) (Request, bool) {
	conn, err := netip.ParseAddr(l.ClientIP)
	if err != nil || l.Time.IsZero() {
		return Request{}, false
	}
	conn = conn.Unmap()
	at := haproxylog.AcceptTimeMillis(l.Raw)
	if at.IsZero() {
		at = l.Time
	}
	r := Request{At: at.UnixMilli(), IP: conn, Status: uint16(l.StatusCode), NoSrv: l.Server == "<NOSRV>"}
	if conn.Is4() {
		r.Conn = conn.As4()
	}
	path := strings.ToLower(l.Path)
	for _, s := range staticSuffixes {
		if strings.HasSuffix(path, s) {
			r.Static = true
			break
		}
	}
	// The forwarded address is only believed on a connection from Cloudflare.
	if contains(cloudflare, conn) {
		v, err := netip.ParseAddr(l.Visitor)
		if !l.Marked || err != nil || v.Unmap() == conn {
			r.IP = netip.Addr{}
			return r, false
		}
		r.IP = v.Unmap()
	}
	return r, true
}

// keyed appends to dst the requests as a rule sees them. With byVisitor the
// address is the visitor's and unknown ones are left out; otherwise it is the
// connection's. dst may be reqs[:0].
func keyed(dst, reqs []Request, byVisitor bool) []Request {
	for _, r := range reqs {
		if !byVisitor {
			r.IP = netip.Addr{}
			if r.Conn != ([4]byte{}) {
				r.IP = netip.AddrFrom4(r.Conn)
			}
		} else if !r.IP.IsValid() {
			continue
		}
		dst = append(dst, r)
	}
	return dst
}

// SortByTime orders requests by accept time: HAProxy logs them when they end.
func SortByTime(reqs []Request) {
	sort.SliceStable(reqs, func(i, j int) bool { return reqs[i].At < reqs[j].At })
}
