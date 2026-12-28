package web

import (
	"fmt"
	"html/template"
	"os"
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

func TestNiceMax(t *testing.T) {
	for in, want := range map[int]int{0: 0, 1: 1, 3: 5, 7: 10, 11: 20, 380: 500, 500: 500, 501: 1000, 8227: 10000} {
		if got := niceMax(in); got != want {
			t.Errorf("niceMax(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestChartFromSeries_AxesPeakAndHover(t *testing.T) {
	counts := []int{0, 100, 380, 20, 60}
	labels := []string{"10:00", "10:01", "10:02", "10:03", "10:04"}
	c := chartFromSeries(counts, labels, "permintaan", 0)
	if c.YMax != 500 || c.Avg != 112 || c.Last != 60 || c.PeakLabel != "10:02" {
		t.Fatalf("chart = %+v", c)
	}
	if len(c.YTicks) != 3 || c.YTicks[0].Label != "0" || c.YTicks[1].Label != "250" || c.YTicks[2].Label != "500" {
		t.Fatalf("y ticks = %+v", c.YTicks)
	}
	if len(c.XTicks) != 5 || c.XTicks[0].Label != "10:00" || c.XTicks[4].Label != "10:04" {
		t.Fatalf("x ticks = %+v", c.XTicks)
	}
	if c.PeakLeft != 50 {
		t.Fatalf("peak left = %v, want 50", c.PeakLeft)
	}
	if len(c.Cols) != 5 || c.Cols[2].Tip != "10:02 · 380 permintaan" {
		t.Fatalf("cols = %+v", c.Cols)
	}
}

func TestChartFromSeries_NoLabelsNoTimeTicks(t *testing.T) {
	c := chartFromSeries([]int{1, 2, 3}, nil, "kejadian", 0)
	if len(c.XTicks) != 0 || c.PeakLabel != "" || c.Cols[1].Tip != "2 kejadian" {
		t.Fatalf("chart = %+v", c)
	}
}

func TestLineChartTemplate_RendersAxesAndHover(t *testing.T) {
	raw, err := os.ReadFile("../../cmd/haproxy-gui/templates/line_chart.html")
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := template.New("").Funcs(TemplateFuncs()).Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := chartFromSeries([]int{0, 100, 380, 20, 60}, []string{"10:00", "10:01", "10:02", "10:03", "10:04"}, "permintaan", 0)
	var sb strings.Builder
	if err := tpl.ExecuteTemplate(&sb, "line_chart", chartView(c, "Permintaan per menit", "Permintaan")); err != nil {
		t.Fatal(err)
	}
	out := sb.String()
	for _, want := range []string{`>500</text>`, `>250</text>`, `>10:04</text>`, `<title>10:02 · 380 permintaan</title>`, `Puncak <strong>380</strong> pukul 10:02`, `Sekarang <strong>60</strong>`, `cx="50.00%"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, `style="`) {
		t.Error("chart must not use inline styles")
	}
}

func TestChartFromSeries_From(t *testing.T) {
	counts := make([]int, 60)
	counts[45] = 7
	c := chartFromSeries(counts, nil, "x", 30)
	if c.FirstX <= 0 || !strings.HasPrefix(c.Points, fmt.Sprintf("%d,", c.FirstX)) || len(c.Cols) != 30 {
		t.Fatalf("FirstX=%d cols=%d points=%.20s", c.FirstX, len(c.Cols), c.Points)
	}
}
