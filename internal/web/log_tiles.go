package web

import (
	"sort"

	"haproxy-gui/internal/haproxylog"
)

// logTileValues are the headline figures above the Log Trafik table. A figure
// is only filled when the log has what it needs; otherwise its Has flag stays
// false and the template leaves the tile out.
type logTileValues struct {
	Requests  int
	Client4xx int
	P95Ms     int
	HasP95    bool
	ErrorPct  float64
	HasError  bool
}

// logTiles computes request count, 95th percentile total time (Tt, nearest
// rank) and the 5xx share. Lines without a status code are not requests.
func logTiles(lines []haproxylog.Line) logTileValues {
	var v logTileValues
	var times []int
	errs := 0
	for _, l := range lines {
		if l.StatusCode <= 0 {
			continue
		}
		v.Requests++
		if l.StatusCode >= 400 && l.StatusCode < 500 {
			v.Client4xx++
		}
		if l.StatusCode >= 500 && l.StatusCode < 600 {
			errs++
		}
		if l.Tt >= 0 {
			times = append(times, l.Tt)
		}
	}
	if v.Requests > 0 {
		v.HasError = true
		v.ErrorPct = float64(errs) * 100 / float64(v.Requests)
	}
	if len(times) > 0 {
		sort.Ints(times)
		rank := (95*len(times) + 99) / 100
		v.P95Ms = times[rank-1]
		v.HasP95 = true
	}
	return v
}
