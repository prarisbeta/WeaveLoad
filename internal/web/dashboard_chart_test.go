package web

import (
	"strings"
	"testing"

	"haproxy-gui/internal/traffic"
)

func TestBuildRequestChart(t *testing.T) {
	c := buildRequestChart([]traffic.Bucket{{Requests: 0}, {Requests: 10}, {Requests: 5}})
	if c.Max != 10 || c.Total != 15 {
		t.Fatalf("max/total = %d/%d", c.Max, c.Total)
	}
	if got := strings.Fields(c.Points); len(got) != 3 || got[0] != "0,78" || got[1] != "300,2" {
		t.Fatalf("points = %q", c.Points)
	}
	if e := buildRequestChart([]traffic.Bucket{{}, {}}); e.Points != "" {
		t.Fatalf("empty traffic must draw nothing, got %q", e.Points)
	}
}
