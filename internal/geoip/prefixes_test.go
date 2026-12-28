package geoip

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/maxmind/mmdbwriter/mmdbtype"
)

func prefixDBs(t *testing.T) *Locator {
	t.Helper()
	c, a := testDBs(t, "DBIP-Country-Lite", "DBIP-ASN-Lite")
	writeDB(t, c, "DBIP-Country-Lite", map[string]mmdbtype.Map{
		"1.0.0.0/24":      countryRec("ID", "Indonesia"),
		"2001:db9::/32":   countryRec("ID", "Indonesia"),
		"10.0.0.0/8":      countryRec("ID", "Indonesia"),
		"18.141.238.0/24": countryRec("SG", "Singapore"),
	})
	writeDB(t, a, "DBIP-ASN-Lite", map[string]mmdbtype.Map{
		"2.0.0.0/16": asnRec(64500, "Example"),
		"1.0.0.0/24": asnRec(64500, "Example"),
		"3.0.0.0/16": asnRec(64501, "Other"),
	})
	l := Open(c, a)
	t.Cleanup(l.Close)
	return l
}

func prefixes(ss ...string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestPrefixesByCountryAndASN(t *testing.T) {
	l := prefixDBs(t)
	got, err := l.Prefixes([]string{"id"}, []uint{64500}, 100)
	if err != nil {
		t.Fatal(err)
	}
	// Sorted, without the duplicate, and without the private range.
	want := prefixes("1.0.0.0/24", "2.0.0.0/16", "2001:db9::/32")
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestPrefixesLimit(t *testing.T) {
	l := prefixDBs(t)
	if _, err := l.Prefixes([]string{"ID"}, []uint{64500}, 2); !errors.Is(err, ErrTooManyPrefixes) {
		t.Errorf("err = %v, want ErrTooManyPrefixes", err)
	}
}

func TestPrefixesNeedsDatabase(t *testing.T) {
	c, _ := testDBs(t, "DBIP-Country-Lite", "DBIP-ASN-Lite")
	only := Open(c, "")
	t.Cleanup(only.Close)
	if _, err := only.Prefixes([]string{"SG"}, []uint{64500}, 100); !errors.Is(err, ErrNoDatabase) {
		t.Errorf("ASN without its database: err = %v", err)
	}
	var none *Locator
	if _, err := none.Prefixes([]string{"SG"}, nil, 100); !errors.Is(err, ErrNoDatabase) {
		t.Errorf("nil Locator: err = %v", err)
	}
}

func TestLocatorBuilt(t *testing.T) {
	var none *Locator
	if !none.Built().IsZero() || prefixDBs(t).Built().IsZero() {
		t.Error("Built")
	}
}
