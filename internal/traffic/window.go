package traffic

import (
	"sort"
	"strings"
	"sync"
	"time"

	"haproxy-gui/internal/haproxylog"
)

const (
	maxDistinct  = 10000 // per top list; past this the list is an estimate
	windowTTL    = 30 * time.Second
	maxCacheKeys = 32
)

// WindowQuery asks for the requests of the window ending at Now, in buckets of
// Step, optionally for one host (normalised).
type WindowQuery struct {
	Now     time.Time
	Window  time.Duration
	Step    time.Duration
	Host    string
	Keyword string // case-insensitive match on the raw line
}

// WindowStats is what one pass over the log yields.
type WindowStats struct {
	Summary  Summary
	Buckets  []Bucket
	DataFrom time.Time // oldest request still in the log file
	Approx   bool      // a top list hit maxDistinct
}

// bump counts key unless the map is full, and reports whether it did not fit.
func bump(m map[string]int, key string) (dropped bool) {
	if _, ok := m[key]; !ok && len(m) >= maxDistinct {
		return true
	}
	m[key]++
	return false
}

// ScanWindow reads the log once, keeping counters and never the lines.
func ScanWindow(path string, q WindowQuery) (WindowStats, error) {
	var st WindowStats
	n := int(q.Window / q.Step)
	first := q.Now.Truncate(q.Step).Add(-time.Duration(n-1) * q.Step)
	st.Buckets = make([]Bucket, n)
	latSum, latN := make([]float64, n), make([]int, n)
	for i := range st.Buckets {
		st.Buckets[i].Start = first.Add(time.Duration(i) * q.Step)
	}
	sources, paths, hosts := map[string]int{}, map[string]int{}, map[string]int{}
	backendReq, backendMs := map[string]int{}, map[string]float64{}
	sumLatency, latencies := 0.0, 0
	keyword := strings.ToLower(strings.TrimSpace(q.Keyword))

	err := haproxylog.Scan(path, first, func(l haproxylog.Line) {
		if l.ClientIP == "" || l.Time.IsZero() {
			return
		}
		if st.DataFrom.IsZero() || l.Time.Before(st.DataFrom) {
			st.DataFrom = l.Time
		}
		if l.Time.Before(first) || (q.Host != "" && haproxylog.NormalizeHost(l.Host) != q.Host) {
			return
		}
		i := int(l.Time.Sub(first) / q.Step)
		if i >= n {
			return
		}
		if keyword != "" && !strings.Contains(strings.ToLower(l.Raw), keyword) {
			return
		}
		b := &st.Buckets[i]
		b.Requests++
		st.Summary.TotalRequests++
		switch {
		case l.StatusCode >= 500 && l.StatusCode < 600:
			b.Errors5xx++
			st.Summary.Total5xx++
		case l.StatusCode >= 400 && l.StatusCode < 500:
			b.Errors4xx++
		}
		st.Approx = bump(sources, l.ClientIP) || st.Approx
		if l.Path != "" {
			st.Approx = bump(paths, l.Path) || st.Approx
		}
		if l.Host != "" {
			st.Approx = bump(hosts, l.Host) || st.Approx
		}
		if l.Tr >= 0 {
			sumLatency += float64(l.Tr)
			latencies++
			latSum[i] += float64(l.Tr)
			latN[i]++
			if l.Backend != "" {
				backendReq[l.Backend]++
				backendMs[l.Backend] += float64(l.Tr)
			}
		}
	})
	if err != nil {
		return WindowStats{}, err
	}
	for i := range st.Buckets {
		if latN[i] > 0 {
			st.Buckets[i].AvgLatencyMs = latSum[i] / float64(latN[i])
		}
	}
	if latencies > 0 {
		st.Summary.AvgLatencyMs = sumLatency / float64(latencies)
	}
	st.Summary.TopSources, st.Summary.TopPaths, st.Summary.TopHosts = topN(sources, 10), topN(paths, 10), topN(hosts, 10)
	for name, reqs := range backendReq {
		st.Summary.SlowerBackends = append(st.Summary.SlowerBackends, BackendLatency{Name: name, AvgMs: backendMs[name] / float64(reqs), Requests: reqs})
	}
	slow := st.Summary.SlowerBackends
	sort.Slice(slow, func(i, j int) bool { return slow[i].AvgMs > slow[j].AvgMs })
	if len(slow) > 10 {
		st.Summary.SlowerBackends = slow[:10]
	}
	return st, nil
}

type windowKey struct {
	path         string
	window, step time.Duration
	host         string
	keyword      string
}

type windowEntry struct {
	at    time.Time
	stats WindowStats
}

// WindowCache keeps results for windowTTL. Its one lock is held while
// scanning, so the log is never read twice at once. Callers must not change
// the slices they get.
type WindowCache struct {
	mu      sync.Mutex
	entries map[windowKey]windowEntry
}

// Locked runs a log read that cannot be cached, so that it does not overlap
// a scan.
func (c *WindowCache) Locked(read func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return read()
}

// Get returns the cached result for q or scans the log.
func (c *WindowCache) Get(path string, q WindowQuery) (WindowStats, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := windowKey{path, q.Window, q.Step, q.Host, q.Keyword}
	if e, ok := c.entries[key]; ok && q.Now.Sub(e.at) < windowTTL {
		return e.stats, nil
	}
	st, err := ScanWindow(path, q)
	if err != nil {
		return WindowStats{}, err
	}
	if c.entries == nil {
		c.entries = map[windowKey]windowEntry{}
	}
	if _, ok := c.entries[key]; !ok && len(c.entries) >= maxCacheKeys {
		var oldest windowKey
		var at time.Time
		for k, e := range c.entries {
			if at.IsZero() || e.at.Before(at) {
				oldest, at = k, e.at
			}
		}
		delete(c.entries, oldest)
	}
	c.entries[key] = windowEntry{at: q.Now, stats: st}
	return st, nil
}
