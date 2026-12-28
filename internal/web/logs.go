package web

import (
	"errors"
	"html/template"
	"net/http"
	"os"
	"time"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/traffic"
)

// LogHandler serves the traffic log viewer: the raw HAProxy access log,
// optionally filtered to one day and/or a keyword. Reachable behind
// auth.RequireCapability(store.CapViewLogs) — same sensitivity level as the
// audit log, since request logs can contain client IPs and URLs.
type LogHandler struct {
	Path      string
	Templates *template.Template
	Now       func() time.Time // nil means time.Now

	Cache *traffic.WindowCache // shared with /traffic; nil means its own
	own   traffic.WindowCache
}

func (h *LogHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dateParam := q.Get("date")
	keyword := q.Get("q")

	var date time.Time
	if dateParam != "" {
		d, err := time.ParseInLocation("2006-01-02", dateParam, time.Local)
		if err != nil {
			http.Error(w, "Format tanggal tidak dikenali, gunakan YYYY-MM-DD.", http.StatusBadRequest)
			return
		}
		date = d
	}

	now := time.Now()
	if h.Now != nil {
		now = h.Now()
	}
	chrome := NewChrome(r, "logs")
	scope := ParseScope(r, chrome.Sites)
	chrome = chrome.WithScope(scope).Keeping(r, "q", "date")

	// A chosen date wins over the range: the list covers that day and the
	// chart its last hour (today: the hour up to now).
	filter := haproxylog.Filter{Date: date, Keyword: keyword, Host: scope.Site}
	query := traffic.WindowQuery{Now: now, Window: scope.Window, Step: scope.Step, Host: scope.Site, Keyword: keyword}
	heading := "1 jam"
	if date.IsZero() {
		filter.Since = now.Add(-scope.Window)
		if scope.Range == "24h" {
			heading = "24 jam"
		}
	} else {
		chrome.RangeOff = true
		query.Window, query.Step = time.Hour, time.Minute
		if end := date.AddDate(0, 0, 1).Add(-time.Second); end.Before(now) {
			query.Now = end
		}
	}

	cache := h.Cache
	if cache == nil {
		cache = &h.own
	}
	var lines []haproxylog.Line
	err := cache.Locked(func() (err error) {
		lines, err = haproxylog.Read(h.Path, filter)
		return err
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "Berkas log belum ditemukan di server. Hubungi administrator untuk memastikan lokasinya sudah benar.", http.StatusInternalServerError)
			return
		}
		http.Error(w, "Log gagal dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// A dated view is not cached: the cache key has no date.
	var stats traffic.WindowStats
	if date.IsZero() {
		stats, err = cache.Get(h.Path, query)
	} else {
		err = cache.Locked(func() (err error) {
			stats, err = traffic.ScanWindow(h.Path, query)
			return err
		})
	}
	if err != nil {
		http.Error(w, "Log gagal dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}

	counts, labels := make([]int, len(stats.Buckets)), make([]string, len(stats.Buckets))
	for i, b := range stats.Buckets {
		counts[i], labels[i] = b.Requests, b.Start.Format("15:04")
	}
	from, since := coverage(stats, query.Step)

	renderTemplate(w, h.Templates, "logs.html", struct {
		Chrome
		Lines        []haproxylog.Line
		Date         string
		Keyword      string
		Today        string
		Tiles        logTileValues
		Chart        requestChart
		Heading, Per string
		Since        string // set when the log starts inside the window
		Empty        bool   // the log holds no request at all
	}{
		Chrome:  chrome,
		Lines:   lines,
		Date:    dateParam,
		Keyword: keyword,
		Today:   now.Format("2006-01-02"),
		Tiles:   logTiles(lines),
		Chart:   chartFromSeries(counts, labels, "permintaan", from),
		Since:   since,
		Empty:   stats.DataFrom.IsZero(),
		Heading: heading,
		Per:     perLabel(query.Step),
	})
}
