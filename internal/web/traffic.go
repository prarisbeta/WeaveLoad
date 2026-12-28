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

	cache traffic.WindowCache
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
	}{Chrome: chrome.WithScope(scope), Per: perLabel(scope.Step)}

	st, err := h.cache.Get(h.LogPath, traffic.WindowQuery{Now: now(), Window: scope.Window, Step: scope.Step, Host: scope.Site})
	if err != nil {
		data.LogErr = true
	} else {
		data.Summary, data.Approx = st.Summary, st.Approx
		counts, errs, labels := make([]int, len(st.Buckets)), make([]int, len(st.Buckets)), make([]string, len(st.Buckets))
		from := 0
		for i, b := range st.Buckets {
			counts[i], errs[i], labels[i] = b.Requests, b.Errors5xx, b.Start.Format("15:04")
			if !st.DataFrom.IsZero() && !b.Start.Add(scope.Step).After(st.DataFrom) {
				from = i + 1
			}
		}
		if from > 0 {
			data.Since = st.DataFrom.Format("15:04")
		}
		data.Requests = chartFromSeries(counts, labels, "permintaan", from)
		data.Errors = chartFromSeries(errs, labels, "galat 5xx", from)
	}
	renderTemplate(w, h.Templates, "traffic.html", data)
}

func perLabel(step time.Duration) string {
	if step == time.Minute {
		return "per menit"
	}
	return "per 15 menit"
}
