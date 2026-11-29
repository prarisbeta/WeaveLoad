package web

import (
	"errors"
	"testing"

	"haproxy-gui/internal/haproxycfg"
)

// activeOnly satisfies ConfigStore for the helpers that only read the config.
type activeOnly struct {
	ConfigStore
	text string
	err  error
}

func (a activeOnly) Active() (string, error) { return a.text, a.err }

func TestWAFState(t *testing.T) {
	connected := haproxycfg.WAFBegin + "\n" + haproxycfg.WAFEnd + "\n"
	blocking := connected + "http-request deny " + haproxycfg.WAFDenyMark + "\n"
	cases := []struct {
		name string
		cfg  ConfigStore
		want string
	}{
		{"nil store", nil, ""},
		{"unreadable", activeOnly{err: errors.New("x")}, ""},
		{"not connected", activeOnly{text: "frontend a\n"}, "off"},
		{"detect only", activeOnly{text: connected}, "detect"},
		{"blocking", activeOnly{text: blocking}, "block"},
	}
	for _, c := range cases {
		if got := wafState(c.cfg); got != c.want {
			t.Errorf("%s: wafState = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestBlocklistGaps(t *testing.T) {
	cfg := "frontend http_in\n    bind :80\n    default_backend b\n\nfrontend https_in\n    bind :443\n    default_backend b\n"
	if g := blocklistGaps(activeOnly{text: cfg}); len(g) != 2 {
		t.Errorf("gaps = %v, want both frontends", g)
	}
	fixed, _, _ := haproxycfg.EnsureBlocklistDeny(cfg, BlocklistFrontends)
	if g := blocklistGaps(activeOnly{text: fixed}); len(g) != 0 {
		t.Errorf("gaps after enforce = %v, want none", g)
	}
	if g := blocklistGaps(activeOnly{text: "global\n"}); len(g) != 0 {
		t.Errorf("config without those frontends must not warn, got %v", g)
	}
}
