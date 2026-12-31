package haproxylog

import (
	"reflect"
	"strings"
	"testing"
)

// Whenever the fast splitter accepts a line it must give what httplogRE gives.
func checkSplit(t *testing.T, s string) bool {
	got := splitHTTPLog(s)
	if got == nil {
		return false
	}
	want := httplogAtRE.FindStringSubmatch(s)
	if want == nil || !reflect.DeepEqual(got[1:], want[1:]) {
		t.Errorf("line %q\n got %q\nwant %q", s, got, want)
	}
	return true
}

func splitSeeds() []string {
	base := benchLine[strings.Index(benchLine, "1.2.3.4:5"):]
	seeds := []string{
		base,
		`::ffff:3.111.138.44:39516 [26/Sep/2026:08:21:10.602] https_in~ https_oms/node02 0/0/3/13/16 200 1045 - - --NI 3/2/0/0/0 0/0 {oms.cni.net.id} "HEAD / HTTP/1.1"`,
		`1.2.3.4:5 [30/Dec/2026:16:00:00.123] a~ b/<NOSRV> -1/-1/-1/-1/0 403 0 - - PR-- 1/1/0/0/0 0/0 "<BADREQ>"`,
		`1.2.3.4:5 [30/Dec/2026:16:00:00.123] a b/s 0/0/1/2/3 200 1 - - ---- 1/1/0/0/0 0/0 {h|Mozilla (x) y|l} {r} gui=waf/9.9.9.9 "GET /a"`,
		`1.2.3.4:5 [30/Dec/2026:16:00:00.123] a b/s 0/0/1/2/3 200 1 - - ---- 1/1/0/0/0 0/0 gui=-/- "GET /a b\"c HTTP/1.1`,
	}
	return seeds
}

func TestSplitHTTPLog_AgreesWithTheRegexp(t *testing.T) {
	for i, s := range splitSeeds() {
		if !checkSplit(t, s) && i != 2 {
			t.Errorf("ordinary line %d was not accepted: %q", i, s)
		}
		for j := range s { // every truncation and a stray character everywhere
			checkSplit(t, s[:j])
			for _, c := range []string{" ", "\"", "/", ":", "{", "}", "-", "x", "\t"} {
				checkSplit(t, s[:j]+c+s[j:])
			}
			checkSplit(t, s[:j]+s[j+1:])
		}
	}
}

func FuzzSplitHTTPLog(f *testing.F) {
	for _, s := range splitSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { checkSplit(t, s) })
}
