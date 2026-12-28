package geoip

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

var (
	// ErrNoDatabase means the database a selection needs is not loaded.
	ErrNoDatabase = errors.New("geoip: database not loaded")
	// ErrTooManyPrefixes means a selection covers more ranges than allowed.
	ErrTooManyPrefixes = errors.New("geoip: too many address ranges")
)

// notPublic are the ranges that are never listed, whatever a database says.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::/127"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// Prefixes returns the address ranges of the given countries (ISO codes) and
// networks (AS numbers), sorted and without duplicates.
func (l *Locator) Prefixes(countries []string, asns []uint, limit int) ([]netip.Prefix, error) {
	if l == nil {
		return nil, ErrNoDatabase
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	seen := map[netip.Prefix]bool{}

	if len(countries) > 0 {
		want := map[string]bool{}
		for _, c := range countries {
			want[strings.ToUpper(c)] = true
		}
		if err := collect(&l.country, seen, limit, func(rec countryRecord) bool {
			return want[rec.Country.ISOCode]
		}); err != nil {
			return nil, err
		}
	}
	if len(asns) > 0 {
		if err := collect(&l.asn, seen, limit, func(rec asnRecord) bool {
			return slices.Contains(asns, rec.Number)
		}); err != nil {
			return nil, err
		}
	}

	out := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out, nil
}

// Built is the date the country database (or the ASN one) was made.
func (l *Locator) Built() time.Time {
	if l == nil {
		return time.Time{}
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, d := range []*db{&l.country, &l.asn} {
		if d.reader != nil {
			return d.reader.Metadata.BuildTime().UTC()
		}
	}
	return time.Time{}
}

// collect adds to seen the public ranges of d whose record matches.
func collect[T any](d *db, seen map[netip.Prefix]bool, limit int, match func(T) bool) error {
	if d.reader == nil {
		return ErrNoDatabase
	}
	for res := range d.reader.Networks() {
		var rec T
		if err := res.Decode(&rec); err != nil {
			return fmt.Errorf("geoip: read %s: %w", d.path, err)
		}
		if !match(rec) {
			continue
		}
		p := res.Prefix()
		if seen[p] || slices.ContainsFunc(notPublic, p.Overlaps) {
			continue
		}
		if len(seen) >= limit {
			return ErrTooManyPrefixes
		}
		seen[p] = true
	}
	return nil
}
