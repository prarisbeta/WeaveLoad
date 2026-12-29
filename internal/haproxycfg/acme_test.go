package haproxycfg

import (
	"strings"
	"testing"
)

// path_beg reads the raw path, so "/.well-known/acme-challenge/../../" would
// pass as ACME while the backend serves "/".
func TestACMEExemptionRejectsDotSegments(t *testing.T) {
	const cfg = "frontend http_in\n        mode http\n        default_backend b\n"
	geo, err := SetGeoBlock(cfg, []string{"http_in"}, "deny")
	if err != nil {
		t.Fatal(err)
	}
	bots, err := SetCrawlerBlock(cfg, []string{"http_in"}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"geo": geo, "crawlers": bots} {
		if strings.Contains(out, "!{ path_beg") {
			t.Errorf("%s: a rule still exempts the raw path", name)
		}
		for _, want := range []string{
			"acl gui_acme_path path_beg /.well-known/acme-challenge/",
			"acl gui_acme_dots path,url_dec -m sub /..",
			"http-request set-var(txn.gui_acme) bool(true) if gui_acme_path !gui_acme_dots",
			"!{ var(txn.gui_acme) -m bool }",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q", name, want)
			}
		}
		if strings.Index(out, "set-var(txn.gui_acme)") > strings.Index(out, "!{ var(txn.gui_acme)") {
			t.Errorf("%s: the variable is read before it is set", name)
		}
	}
}
