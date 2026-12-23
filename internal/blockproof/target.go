package blockproof

import (
	"fmt"
	"net/netip"
	"strings"
)

// parseTarget reads one blocklist entry: an address or a CIDR range.
func parseTarget(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(raw); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	if p, err := netip.ParsePrefix(raw); err == nil {
		return p.Masked(), nil
	}
	return netip.Prefix{}, fmt.Errorf("%q bukan alamat IP atau CIDR", raw)
}

// Key is the one spelling a target is stored under: plain IPv4 for mapped
// addresses, a bare address for single-host ranges, a masked range otherwise.
func Key(raw string) (string, error) {
	p, err := parseTarget(raw)
	if err != nil {
		return "", err
	}
	if p.IsSingleIP() {
		return p.Addr().String(), nil
	}
	return p.String(), nil
}

// Addrs lists the addresses tested for a target: the address itself, or the
// first and last address of a range.
func Addrs(key string) ([]netip.Addr, error) {
	p, err := parseTarget(key)
	if err != nil {
		return nil, err
	}
	if p.IsSingleIP() {
		return []netip.Addr{p.Addr()}, nil
	}
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	last, _ := netip.AddrFromSlice(b)
	return []netip.Addr{p.Addr(), last}, nil
}
