package web

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/traffic"
)

// requestChart is the last hour of requests as an SVG polyline, drawn on a
// 600x80 canvas. Points is empty when there is nothing to draw.
type requestChart struct {
	Points string
	Max    int
	Total  int
}

const (
	chartMinutes = 60
	chartW       = 600
	chartH       = 80
	chartTTL     = 30 * time.Second
)

// buildRequestChart turns per-minute buckets into polyline points.
func buildRequestChart(buckets []traffic.Bucket) requestChart {
	counts := make([]int, len(buckets))
	for i, b := range buckets {
		counts[i] = b.Requests
	}
	return chartFromCounts(counts)
}

// chartFromCounts draws one polyline point per count, oldest first.
func chartFromCounts(counts []int) requestChart {
	var c requestChart
	for _, n := range counts {
		c.Total += n
		if n > c.Max {
			c.Max = n
		}
	}
	if c.Max == 0 || len(counts) < 2 {
		return c
	}
	pts := make([]string, len(counts))
	for i, n := range counts {
		x := i * chartW / (len(counts) - 1)
		y := chartH - n*(chartH-4)/c.Max - 2
		pts[i] = fmt.Sprintf("%d,%d", x, y)
	}
	c.Points = strings.Join(pts, " ")
	return c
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
	lines, err := haproxylog.Read(logPath, haproxylog.Filter{Date: now, Limit: seriesLogLines})
	if err != nil {
		return requestChart{}
	}
	cc.data = buildRequestChart(traffic.Timeseries(lines, now, chartMinutes*time.Minute, time.Minute, ""))
	cc.at = now
	return cc.data
}
