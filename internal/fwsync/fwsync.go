// Package fwsync decides which blocked addresses may also be dropped at the
// operating-system firewall. It only plans: it never runs firewall-cmd, so a
// mistake here cannot lock anyone out until a human applies the plan.
package fwsync

import (
	"bufio"
	"io"
	"net/netip"
	"sort"
	"strings"

	"haproxy-gui/internal/haproxycfg"
)

// Why an entry was left out of the plan.
const (
	ReasonInvalid     = "invalid"
	ReasonReserved    = "reserved"
	ReasonTooBroad    = "too-broad"
	ReasonCloudflare  = "cloudflare"
	ReasonAllowlisted = "allowlisted"
)

// Minimum prefix lengths. A /8 or a /16 from a typo would cut off a country.
const (
	minV4Bits = 16
	minV6Bits = 32
)

// Skip is one entry left out of the plan, with the reason.
type Skip struct {
	Entry  string
	Reason string
}

// Result is the plan: prefixes to drop, and what was refused and why.
type Result struct {
	V4, V6  []string
	Skipped []Skip
}

// ParseList reads a HAProxy list file: one entry per line, # starts a comment.
func ParseList(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// parse accepts a bare address or a CIDR and returns it as a masked prefix,
// with IPv4-mapped IPv6 addresses turned back into IPv4.
func parse(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		a := p.Addr()
		bits := p.Bits()
		if a.Is4In6() {
			a, bits = a.Unmap(), bits-96
			if bits < 0 {
				return netip.Prefix{}, false
			}
		}
		p = netip.PrefixFrom(a, bits)
		return p.Masked(), p.IsValid()
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// reserved is private, loopback, link-local, CGNAT, multicast or unspecified
// space. The firewall must never drop it: that is where the admins and the
// backend servers live.
func reserved(p netip.Prefix) bool {
	a := p.Addr()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	return a.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

func cloudflare() []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.Fields(haproxycfg.CloudflareCIDRs) {
		if p, ok := parse(f); ok {
			out = append(out, p)
		}
	}
	return out
}

func overlapsAny(p netip.Prefix, set []netip.Prefix) bool {
	for _, q := range set {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

// Plan turns the blocked entries into firewall drops. An entry is refused if
// it is invalid, reserved, wider than /16 (IPv4) or /32 (IPv6), Cloudflare, or
// overlaps anything on the allowlist, in either direction. Unparsable
// allowlist entries are ignored.
func Plan(blocked, allowed []string) Result {
	var allow []netip.Prefix
	for _, s := range allowed {
		if p, ok := parse(s); ok {
			allow = append(allow, p)
		}
	}
	cf := cloudflare()

	var res Result
	seen := map[netip.Prefix]bool{}
	for _, entry := range blocked {
		entry = strings.TrimSpace(entry)
		p, ok := parse(entry)
		if !ok {
			res.Skipped = append(res.Skipped, Skip{entry, ReasonInvalid})
			continue
		}
		reason := ""
		switch {
		case reserved(p):
			reason = ReasonReserved
		case p.Addr().Is4() && p.Bits() < minV4Bits, p.Addr().Is6() && p.Bits() < minV6Bits:
			reason = ReasonTooBroad
		case overlapsAny(p, cf):
			reason = ReasonCloudflare
		case overlapsAny(p, allow):
			reason = ReasonAllowlisted
		}
		if reason != "" {
			res.Skipped = append(res.Skipped, Skip{entry, reason})
			continue
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		if p.Addr().Is4() {
			res.V4 = append(res.V4, p.String())
		} else {
			res.V6 = append(res.V6, p.String())
		}
	}
	sort.Strings(res.V4)
	sort.Strings(res.V6)
	return res
}
