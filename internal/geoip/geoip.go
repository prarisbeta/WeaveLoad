// Package geoip answers "where does this IP come from?" from offline MaxMind
// DB (.mmdb) files: a country database and an ASN database, in either the
// DB-IP Lite or the MaxMind GeoLite2 layout (they share field names). Every
// lookup is local; no IP ever leaves the host. With no database loaded a
// lookup simply returns an empty Info.
package geoip

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Info is what the databases know about one IP. Fields are empty when the
// IP is private, unknown or the matching database is not loaded.
type Info struct {
	Country     string `json:"country,omitempty"`      // ISO 3166-1 alpha-2, e.g. "SG"
	CountryName string `json:"country_name,omitempty"` // English name, e.g. "Singapore"
	ASN         uint   `json:"asn,omitempty"`          // e.g. 16509
	ASOrg       string `json:"as_org,omitempty"`       // e.g. "Amazon.com, Inc."
}

// Empty reports whether nothing is known.
func (i Info) Empty() bool { return i.Country == "" && i.ASN == 0 && i.ASOrg == "" }

type countryRecord struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
}

type asnRecord struct {
	Number uint   `maxminddb:"autonomous_system_number"`
	Org    string `maxminddb:"autonomous_system_organization"`
}

// db is one opened .mmdb file, re-opened when the file on disk changes.
type db struct {
	path    string
	reader  *maxminddb.Reader
	modTime time.Time
	dbType  string // Metadata.DatabaseType, e.g. "DBIP-Country-Lite" or "GeoLite2-ASN"
}

// Locator looks IPs up in the country and ASN databases. The zero value
// (or a nil *Locator) is valid and knows nothing.
type Locator struct {
	mu      sync.RWMutex
	country db
	asn     db
}

// Open returns a Locator over the given files; either path may be empty.
// A file that is missing now is not an error: it is picked up by Reload once
// it appears (for example after the first download).
func Open(countryPath, asnPath string) *Locator {
	l := &Locator{country: db{path: countryPath}, asn: db{path: asnPath}}
	l.Reload()
	return l
}

// Reload re-opens each database whose file changed since it was loaded.
func (l *Locator) Reload() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, d := range []*db{&l.country, &l.asn} {
		if err := d.reload(); err != nil {
			log.Printf("geoip: %v", err)
		}
	}
}

func (d *db) reload() error {
	if d.path == "" {
		return nil
	}
	st, err := os.Stat(d.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if d.reader != nil && st.ModTime().Equal(d.modTime) {
		return nil
	}
	r, err := maxminddb.Open(d.path)
	if err != nil {
		return fmt.Errorf("open %s: %w", d.path, err)
	}
	if d.reader != nil {
		d.reader.Close()
	}
	d.reader, d.modTime, d.dbType = r, st.ModTime(), r.Metadata.DatabaseType
	log.Printf("geoip: loaded %s (%s, built %s)", d.path, r.Metadata.DatabaseType,
		r.Metadata.BuildTime().UTC().Format("2006-01-02"))
	return nil
}

// Loaded reports whether at least one database is open.
func (l *Locator) Loaded() bool {
	if l == nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.country.reader != nil || l.asn.reader != nil
}

// Lookup returns what the databases know about ip. IPv4-mapped IPv6 is
// looked up as IPv4; anything that is not an IP returns an empty Info.
func (l *Locator) Lookup(ip string) Info {
	var out Info
	if l == nil {
		return out
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return out
	}
	addr = addr.Unmap()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
		return out
	}

	l.mu.RLock()
	defer l.mu.RUnlock()
	if r := l.country.reader; r != nil {
		var rec countryRecord
		if err := r.Lookup(addr).Decode(&rec); err == nil {
			out.Country, out.CountryName = rec.Country.ISOCode, rec.Country.Names["en"]
		}
	}
	if r := l.asn.reader; r != nil {
		var rec asnRecord
		if err := r.Lookup(addr).Decode(&rec); err == nil {
			out.ASN, out.ASOrg = rec.Number, rec.Org
		}
	}
	return out
}

// Credit is the attribution line the licence of the loaded databases asks
// pages to show: CC BY 4.0 for DB-IP Lite, MaxMind's wording for GeoLite2.
// Empty when nothing is loaded.
func (l *Locator) Credit() string {
	if l == nil {
		return ""
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	var dbip, maxmind bool
	for _, d := range []*db{&l.country, &l.asn} {
		if d.reader == nil {
			continue
		}
		switch t := strings.ToLower(d.dbType); {
		case strings.HasPrefix(t, "dbip"):
			dbip = true
		case strings.HasPrefix(t, "geolite2"), strings.HasPrefix(t, "geoip2"):
			maxmind = true
		}
	}
	var parts []string
	if dbip {
		parts = append(parts, Attribution)
	}
	if maxmind {
		parts = append(parts, MaxMindAttribution)
	}
	return strings.Join(parts, "; ")
}

// MaxMindAttribution is the credit line the GeoLite2 licence asks for.
const MaxMindAttribution = "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com"

// Close releases the databases.
func (l *Locator) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, d := range []*db{&l.country, &l.asn} {
		if d.reader != nil {
			d.reader.Close()
			d.reader = nil
		}
	}
}
