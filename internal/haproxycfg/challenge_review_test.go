package haproxycfg

import (
	"strings"
	"testing"
)

func TestChallengeClosesBypasses(t *testing.T) {
	out := mustChallenge(t, layerCfg, true, false)
	for name, want := range map[string]string{
		"dot segments":     "acl gui_ch_dots path,url_dec -m sub /..",
		"path exemption":   "http-request set-var(txn.gui_ch_skip) bool(true) if gui_ch_path !gui_ch_dots",
		"trailing dot":     "req.hdr(host),lower,field(1,:),rtrim(.)",
		"direct http":      "!{ ssl_fc } !gui_ch_cf",
		"flexible SSL":     "gui_ch_cf !{ req.hdr(X-Forwarded-Proto) -m str -i https }",
		"skip is honoured": "acl gui_ch_free var(txn.gui_ch_skip) -m bool",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%s: missing %q", name, want)
		}
	}
	if strings.Contains(out, "acl gui_ch_free path_beg") {
		t.Error("path exemption still skips the dot check")
	}
}
