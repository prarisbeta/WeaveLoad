// Package timemachine replays old access logs against a rule that is not in
// force, to show whom it would have refused. It never talks to HAProxy.
package timemachine

import (
	"net/netip"
	"sort"
	"strings"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/haproxylog"
)

// Request is the little of a log line a simulation keeps in memory.
type Request struct {
	At     time.Time
	IP     netip.Addr
	Status int
	Static bool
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

// FromLine turns a log line into a request. It reports false when the line has
// no client, or came through Cloudflare without the visitor's address.
func FromLine(l haproxylog.Line) (Request, bool) {
	ip, err := netip.ParseAddr(l.ClientIP)
	if err != nil || l.Time.IsZero() {
		return Request{}, false
	}
	// The forwarded address is only believed on a connection from Cloudflare.
	if contains(cloudflare, ip) {
		v, err := netip.ParseAddr(l.Visitor)
		if !l.Marked || err != nil || v == ip {
			return Request{}, false
		}
		ip = v
	}
	at := haproxylog.AcceptTimeMillis(l.Raw)
	if at.IsZero() {
		at = l.Time
	}
	r := Request{At: at, IP: ip.Unmap(), Status: l.StatusCode}
	path := strings.ToLower(l.Path)
	for _, s := range staticSuffixes {
		if strings.HasSuffix(path, s) {
			r.Static = true
			break
		}
	}
	return r, true
}

// SortByTime orders requests by accept time: HAProxy logs them when they end.
func SortByTime(reqs []Request) {
	sort.SliceStable(reqs, func(i, j int) bool { return reqs[i].At.Before(reqs[j].At) })
}
