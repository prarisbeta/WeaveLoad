package haproxycfg

import (
	"reflect"
	"strings"
	"testing"
)

const domainCfg = `global
        maxconn 1

backend https_cz_palapacloud
        balance roundrobin
        cookie SERVERID insert indirect nocache
        http-check send meth GET uri / ver HTTP/1.1 hdr Host clientzone.palapacloud.id
        http-check expect rstatus ^[234]
        server node1 116.66.206.29:443 cookie node1 ssl verify none sni str(clientzone.palapacloud.id) check check-ssl check-sni clientzone.palapacloud.id
        server node2 192.168.200.103:443 cookie node2 ssl verify none sni str(clientzone.palapacloud.id) disabled check check-ssl check-sni clientzone.palapacloud.id

backend https_other
        http-check send meth GET uri / ver HTTP/1.1 hdr Host clientzone.palapacloud.id
        server a 10.0.0.1:443 ssl verify none sni str(xclientzone.palapacloud.id) check check-sni clientzone.palapacloud.id.example
`

func TestValidDomain(t *testing.T) {
	for _, ok := range []string{"cacti-clone.cni.net.id", "a.id", "1dataid.id", "x-y.example.com"} {
		if !ValidDomain(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "nodots", "-a.id", "a-.id", "a..id", "A.id", "a b.id", "a_b.id", "a.id/", strings.Repeat("a", 64) + ".id", strings.Repeat("a.", 130) + "id"} {
		if ValidDomain(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestReplaceTokenOnlyWholeNames(t *testing.T) {
	got, n := replaceToken("hdr Host a.id sni str(xa.id) check-sni a.id.org cdn.a.id a.id", "a.id", "b.id")
	if n != 2 || got != "hdr Host b.id sni str(xa.id) check-sni a.id.org cdn.a.id b.id" {
		t.Errorf("got %q (%d replacements)", got, n)
	}
	if _, n := replaceToken("anything", "", "x"); n != 0 {
		t.Error("an empty needle must replace nothing")
	}
}

func TestPoolDomains(t *testing.T) {
	if got := PoolDomains(domainCfg, "https_cz_palapacloud"); !reflect.DeepEqual(got, []string{"clientzone.palapacloud.id"}) {
		t.Errorf("domains = %v", got)
	}
	if got := PoolDomains(domainCfg, "missing"); got != nil {
		t.Errorf("unknown pool = %v", got)
	}
}

func TestSetPoolDomain_RenamesHostSNIAndCheckSNIInOnePoolOnly(t *testing.T) {
	got, changes, err := SetPoolDomain(domainCfg, "https_cz_palapacloud", "clientzone.palapacloud.id", "cacti-clone.cni.net.id")
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 3 { // the http-check line and both server lines
		t.Fatalf("changes = %+v, want 3 lines", changes)
	}
	pool := got[strings.Index(got, "backend https_cz_palapacloud"):strings.Index(got, "backend https_other")]
	if strings.Contains(pool, "clientzone") {
		t.Errorf("the old name survived in its own pool:\n%s", pool)
	}
	for _, want := range []string{"hdr Host cacti-clone.cni.net.id", "sni str(cacti-clone.cni.net.id)", "check-sni cacti-clone.cni.net.id"} {
		if !strings.Contains(pool, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The other pool is untouched, even though it mentions the same name.
	if other := got[strings.Index(got, "backend https_other"):]; !strings.Contains(other, "hdr Host clientzone.palapacloud.id") || !strings.Contains(other, "xclientzone") {
		t.Errorf("another pool was modified:\n%s", other)
	}
	// "disabled" and everything else on the line is kept.
	if !strings.Contains(got, "ssl verify none sni str(cacti-clone.cni.net.id) disabled check check-ssl") {
		t.Error("server options were disturbed")
	}
}

func TestSetPoolDomain_NoMatchAndUnknownPool(t *testing.T) {
	got, changes, err := SetPoolDomain(domainCfg, "https_cz_palapacloud", "nothere.example.com", "x.example.com")
	if err != nil || len(changes) != 0 || got != domainCfg {
		t.Errorf("no match must leave the text alone: err=%v changes=%d", err, len(changes))
	}
	if _, _, err := SetPoolDomain(domainCfg, "missing", "a.id", "b.id"); err == nil {
		t.Error("an unknown pool must be an error")
	}
}
