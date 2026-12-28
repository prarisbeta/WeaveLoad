package web

import (
	"html/template"
	"net/http"
	"time"

	"haproxy-gui/internal/traffic"
)

// TrafficHandler serves the /traffic page: request and error charts and the
// top lists for the chosen domain and range.
type TrafficHandler struct {
	LogPath   string
	Templates *template.Template
	Now       func() time.Time // nil means time.Now

	Cache *traffic.WindowCache // shared with /logs; nil means its own
	own   traffic.WindowCache
}

func (h *TrafficHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	chrome := NewChrome(r, "traffic")
	scope := ParseScope(r, chrome.Sites)
	data := struct {
		Chrome
		Summary          traffic.Summary
		Requests, Errors requestChart
		Per              string
		Since            string // set when the log starts inside the window
		Approx           bool
		LogErr           bool
		Empty            bool // the log holds no request at all
	}{Chrome: chrome.WithScope(scope), Per: perLabel(scope.Step)}

	cache := h.Cache
	if cache == nil {
		cache = &h.own
	}
	st, err := cache.Get(h.LogPath, traffic.WindowQuery{Now: now(), Window: scope.Window, Step: scope.Step, Host: scope.Site})
	if err != nil {
		data.LogErr = true
	} else {
		data.Summary, data.Approx = st.Summary, st.Approx
		counts, errs, labels := make([]int, len(st.Buckets)), make([]int, len(st.Buckets)), make([]string, len(st.Buckets))
		for i, b := range st.Buckets {
			counts[i], errs[i], labels[i] = b.Requests, b.Errors5xx, b.Start.Format("15:04")
		}
		var from int
		from, data.Since = coverage(st, scope.Step)
		data.Empty = st.DataFrom.IsZero()
		data.Requests = chartFromSeries(counts, labels, "permintaan", from)
		data.Errors = chartFromSeries(errs, labels, "galat 5xx", from)
	}
	renderTemplate(w, h.Templates, "traffic.html", data)
}

// coverage says where the log's data starts inside the window: the number of
// buckets before it and, when there are any, the time it starts.
func coverage(st traffic.WindowStats, step time.Duration) (from int, since string) {
	if st.DataFrom.IsZero() {
		return 0, ""
	}
	for i, b := range st.Buckets {
		if !b.Start.Add(step).After(st.DataFrom) {
			from = i + 1
		}
	}
	if from > 0 {
		since = st.DataFrom.Format("15:04")
	}
	return from, since
}

func perLabel(step time.Duration) string {
	if step == time.Minute {
		return "per menit"
	}
	return "per 15 menit"
}
