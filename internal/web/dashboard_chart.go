package web

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/traffic"
)

// requestChart is a series drawn as an SVG polyline on a 600x80 canvas, plus
// the axis, peak and hover data the template overlays on it. Points is empty
// when there is nothing to draw.
type requestChart struct {
	Points string
	Max    int
	Total  int

	YMax      int         // top of the y axis: Max rounded up to 1, 2 or 5 x 10^k
	YTicks    []chartTick // horizontal gridlines with value labels
	XTicks    []chartTick // time labels under the plot
	Cols      []chartCol  // one hover column per point
	PeakLeft  float64     // percent from the left of the highest point
	PeakTop   float64     // percent from the top of the highest point
	PeakLabel string      // time of the highest point, when labels are known
	Avg       int
	Last      int
	LastLeft  float64
	LastTop   float64
	FirstX    int // canvas x of the first point; later than 0 when the data starts late
}

const (
	chartMinutes = 60
	chartW       = 600
	chartH       = 80
	chartTTL     = 30 * time.Second
)

// buildRequestChart turns per-minute buckets into a labelled chart.
func buildRequestChart(buckets []traffic.Bucket) requestChart {
	counts := make([]int, len(buckets))
	labels := make([]string, len(buckets))
	for i, b := range buckets {
		counts[i] = b.Requests
		labels[i] = b.Start.Format("15:04")
	}
	return chartFromSeries(counts, labels, "permintaan", 0)
}

// chartFromCounts draws one polyline point per count, oldest first, without
// time labels.
func chartFromCounts(counts []int) requestChart {
	return chartFromSeries(counts, nil, "", 0)
}

// niceMax rounds n up to 1, 2 or 5 times a power of ten so the gridlines land
// on round numbers.
func niceMax(n int) int {
	if n <= 0 {
		return 0
	}
	step := 1
	for step*10 < n {
		step *= 10
	}
	for _, m := range []int{1, 2, 5, 10} {
		if m*step >= n {
			return m * step
		}
	}
	return 10 * step
}

// chartFromSeries builds the chart. labels, when set, holds one time label per
// count and unit names what is counted in the hover text. Counts before from
// have no data and are left blank rather than drawn as zero.
func chartFromSeries(counts []int, labels []string, unit string, from int) requestChart {
	var c requestChart
	peak := 0
	for i, n := range counts {
		c.Total += n
		if n > c.Max {
			c.Max, peak = n, i
		}
	}
	if c.Max == 0 || len(counts) < 2 {
		return c
	}
	last := len(counts) - 1
	c.YMax = niceMax(c.Max)
	from = max(0, min(from, len(counts)-1))
	c.Avg = c.Total / (len(counts) - from)
	c.Last = counts[last]
	topExact := func(n int) float64 {
		return (float64(chartH) - float64(n)*float64(chartH-4)/float64(c.YMax) - 2) / chartH * 100
	}
	left := func(i int) float64 { return float64(i) * 100 / float64(last) }

	pts := make([]string, len(counts)-from)
	c.Cols = make([]chartCol, len(counts)-from)
	c.FirstX = from * chartW / last
	for i, n := range counts {
		if i < from {
			continue
		}
		x := i * chartW / last
		y := chartH - n*(chartH-4)/c.YMax - 2
		pts[i-from] = fmt.Sprintf("%d,%d", x, y)
		tip := formatNum(n) + " " + unit
		if i < len(labels) && labels[i] != "" {
			tip = labels[i] + " · " + tip
		}
		c.Cols[i-from] = chartCol{Left: left(i), Width: 100 / float64(last), Tip: strings.TrimSpace(tip)}
	}
	c.Points = strings.Join(pts, " ")

	for _, v := range []int{0, c.YMax / 2, c.YMax} {
		c.YTicks = append(c.YTicks, chartTick{Top: topExact(v), Label: formatNum(v)})
	}
	if len(labels) == len(counts) {
		for _, i := range []int{0, last / 4, last / 2, last * 3 / 4, last} {
			c.XTicks = append(c.XTicks, chartTick{Left: left(i), Label: labels[i]})
		}
		c.PeakLabel = labels[peak]
	}
	c.PeakLeft, c.PeakTop = left(peak), topExact(c.Max)
	c.LastLeft, c.LastTop = left(last), topExact(c.Last)
	return c
}

// chartTick is one axis label. Y ticks use Top, X ticks use Left (percent).
type chartTick struct {
	Top, Left float64
	Label     string
}

// chartCol is the hover target of one point.
type chartCol struct {
	Left, Width float64
	Tip         string
}

// chartCache keeps the log scan off the 5-second dashboard poll.
type chartCache struct {
	mu   sync.Mutex
	at   time.Time
	data requestChart
}

func (cc *chartCache) get(logPath string, now time.Time) requestChart {
	if logPath == "" {
		return requestChart{}
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if !cc.at.IsZero() && now.Sub(cc.at) < chartTTL {
		return cc.data
	}
	lines, err := haproxylog.Read(logPath, haproxylog.Filter{Date: now, Since: now.Add(-(chartMinutes + 1) * time.Minute), Limit: seriesLogLines})
	if err != nil {
		return requestChart{}
	}
	cc.data = buildRequestChart(traffic.Timeseries(lines, now, chartMinutes*time.Minute, time.Minute, ""))
	cc.at = now
	return cc.data
}

// lineChartView is what the line_chart template renders.
type lineChartView struct {
	Chart       requestChart
	Label, Unit string
	Per         string // bucket size in words
}

// chartView pairs a chart with its accessible label and the unit named in the
// legend.
func chartView(c requestChart, label, unit string, per ...string) lineChartView {
	v := lineChartView{Chart: c, Label: label, Unit: unit, Per: "per menit"}
	if len(per) > 0 {
		v.Per = per[0]
	}
	return v
}
