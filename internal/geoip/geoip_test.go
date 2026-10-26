package geoip

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// writeDB writes a small .mmdb of the given type to path, mapping each CIDR
// to its record.
func writeDB(t *testing.T, path, dbType string, records map[string]mmdbtype.Map) {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: dbType, RecordSize: 24, IncludeReservedNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	for cidr, rec := range records {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Insert(n, rec); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := w.WriteTo(f); err != nil {
		t.Fatal(err)
	}
}

func countryRec(code, name string) mmdbtype.Map {
	return mmdbtype.Map{"country": mmdbtype.Map{
		"iso_code": mmdbtype.String(code),
		"names":    mmdbtype.Map{"en": mmdbtype.String(name)},
	}}
}

func asnRec(n uint32, org string) mmdbtype.Map {
	return mmdbtype.Map{
		"autonomous_system_number":       mmdbtype.Uint32(n),
		"autonomous_system_organization": mmdbtype.String(org),
	}
}

func testDBs(t *testing.T, countryType, asnType string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	c, a := filepath.Join(dir, "country.mmdb"), filepath.Join(dir, "asn.mmdb")
	writeDB(t, c, countryType, map[string]mmdbtype.Map{"18.141.238.0/24": countryRec("SG", "Singapore")})
	writeDB(t, a, asnType, map[string]mmdbtype.Map{"18.141.0.0/16": asnRec(16509, "Amazon.com, Inc.")})
	return c, a
}

func TestLocator_LookupCombinesCountryAndASN(t *testing.T) {
	c, a := testDBs(t, "DBIP-Country-Lite", "DBIP-ASN-Lite")
	loc := Open(c, a)
	t.Cleanup(loc.Close)
	if !loc.Loaded() {
		t.Fatal("databases not loaded")
	}
	want := Info{Country: "SG", CountryName: "Singapore", ASN: 16509, ASOrg: "Amazon.com, Inc."}
	for _, ip := range []string{"18.141.238.237", "::ffff:18.141.238.237"} {
		if got := loc.Lookup(ip); got != want {
			t.Errorf("Lookup(%q) = %+v, want %+v", ip, got, want)
		}
	}
	// In the ASN range but outside the country range: ASN only.
	if got := loc.Lookup("18.141.1.1"); got.Country != "" || got.ASN != 16509 {
		t.Errorf("Lookup(18.141.1.1) = %+v, want ASN only", got)
	}
	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "8.8.8.8", "not-an-ip"} {
		if got := loc.Lookup(ip); !got.Empty() {
			t.Errorf("Lookup(%q) = %+v, want empty", ip, got)
		}
	}
	if got := loc.Credit(); got != Attribution {
		t.Errorf("Credit() = %q, want the DB-IP line", got)
	}
}

func TestLocator_NilAndMissingFilesAreEmpty(t *testing.T) {
	var nilLoc *Locator
	if !nilLoc.Lookup("18.141.238.237").Empty() || nilLoc.Loaded() || nilLoc.Credit() != "" {
		t.Error("a nil Locator must know nothing")
	}
	nilLoc.Reload()
	nilLoc.Close()

	dir := t.TempDir()
	loc := Open(filepath.Join(dir, "missing-country.mmdb"), "")
	t.Cleanup(loc.Close)
	if loc.Loaded() {
		t.Error("missing file must not count as loaded")
	}
}

func TestLocator_ReloadPicksUpReplacedFile(t *testing.T) {
	dir := t.TempDir()
	c := filepath.Join(dir, "country.mmdb")
	loc := Open(c, "")
	t.Cleanup(loc.Close)

	writeDB(t, c, "GeoLite2-Country", map[string]mmdbtype.Map{"18.141.238.0/24": countryRec("SG", "Singapore")})
	loc.Reload()
	if got := loc.Lookup("18.141.238.237").Country; got != "SG" {
		t.Fatalf("after first file, country = %q, want SG", got)
	}
	if got := loc.Credit(); got != MaxMindAttribution {
		t.Errorf("Credit() = %q, want the MaxMind line", got)
	}

	next := filepath.Join(dir, "next.mmdb")
	writeDB(t, next, "GeoLite2-Country", map[string]mmdbtype.Map{"18.141.238.0/24": countryRec("ID", "Indonesia")})
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(next, later, later); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, c); err != nil {
		t.Fatal(err)
	}
	loc.Reload()
	if got := loc.Lookup("18.141.238.237").Country; got != "ID" {
		t.Errorf("after replacement, country = %q, want ID", got)
	}
}
