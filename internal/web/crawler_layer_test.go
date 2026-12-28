package web

import (
	"slices"
	"testing"

	"haproxy-gui/internal/haproxycfg"
)

func TestCrawlerLayer(t *testing.T) {
	if !slices.Contains(attackLayers, "botlog") {
		t.Error("attacks filter does not accept botlog")
	}
	cfg := "frontend http_in\n    bind :80\n    default_backend web\n"
	for _, c := range []struct {
		deny, watch bool
		want        string
	}{{true, false, "on"}, {false, true, "watch"}, {true, true, "on"}, {false, false, ""}} {
		text, err := haproxycfg.SetCrawlerBlock(cfg, []string{"http_in"}, c.deny, c.watch)
		if err != nil {
			t.Fatal(err)
		}
		if got := layerStates(text)["bot"]; got != c.want {
			t.Errorf("deny=%v watch=%v: state %q, want %q", c.deny, c.watch, got, c.want)
		}
	}
}
