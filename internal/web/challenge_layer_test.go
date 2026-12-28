package web

import (
	"slices"
	"testing"

	"haproxy-gui/internal/haproxycfg"
)

func TestChallengeLayerState(t *testing.T) {
	for _, code := range []string{"challenge", "challengelog"} {
		if !slices.Contains(attackLayers, code) {
			t.Errorf("attacks filter does not accept %s", code)
		}
		if got := layerName(code); got != "Cek browser" {
			t.Errorf("layerName(%s) = %q", code, got)
		}
	}
	cfg := "frontend http_in\n    bind :80\n    default_backend web\n"
	for _, c := range []struct {
		on, watch bool
		want      string
	}{{true, false, "on"}, {false, true, "watch"}, {true, true, "on"}, {false, false, ""}} {
		text, err := haproxycfg.SetChallengeBlock(cfg, []string{"http_in"}, c.on, c.watch, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := layerStates(text)["challenge"]; got != c.want {
			t.Errorf("on=%v watch=%v: state %q, want %q", c.on, c.watch, got, c.want)
		}
	}
}
