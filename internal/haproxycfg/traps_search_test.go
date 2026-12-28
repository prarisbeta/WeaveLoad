package haproxycfg

import (
	"slices"
	"testing"
)

// The trap rule is about AI crawlers: it must never slow or refuse search engines.
func TestTrapTokensLeaveSearchEnginesOut(t *testing.T) {
	got := crawlerTokens()
	for _, token := range []string{"googlebot", "bingbot"} {
		if slices.Contains(got, token) {
			t.Errorf("trap ACL lists %s", token)
		}
	}
	if !slices.Contains(got, "gptbot") {
		t.Error("gptbot missing")
	}
}
