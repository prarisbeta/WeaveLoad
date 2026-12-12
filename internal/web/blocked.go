package web

import (
	"encoding/csv"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"haproxy-gui/internal/blocked"
)

// blockedSources are the values the source filter accepts.
var blockedSources = map[string]bool{
	"": true, blocked.SourceBlocklist: true, blocked.SourcePolicy: true, blocked.SourceTrap: true,
	blocked.SourceCluster: true, blocked.SourceCrawler: true, blocked.SourceWAF: true,
}

// blockedQuery reads the shared filters from a request. ok is false when a
// filter value is not recognised.
func blockedQuery(r *http.Request) (blocked.Query, bool) {
	q := r.URL.Query()
	src := q.Get("source")
	if !blockedSources[src] {
		return blocked.Query{}, false
	}
	var since time.Time
	switch s := q.Get("since"); s {
	case "", "all":
	case "1h", "24h", "7d":
		since = sinceFromQuery(s)
	default:
		return blocked.Query{}, false
	}
	return blocked.Query{Source: src, Frontend: q.Get("frontend"), Since: since}, true
}

// BlockedPage renders /security/blocked: every refused target, with filters
// and a CSV link.
type BlockedPage struct {
	Deps      blocked.Deps
	Templates *template.Template
}

func (h *BlockedPage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q, ok := blockedQuery(r)
	if !ok {
		http.Error(w, "filter tidak dikenal", http.StatusBadRequest)
		return
	}
	entries := blocked.Collect(h.Deps, q, time.Now())
	renderTemplate(w, h.Templates, "blocked.html", struct {
		Chrome
		Entries []blocked.Entry
		Query   blocked.Query
		Raw     map[string]string
	}{
		Chrome:  NewChrome(r, "security"),
		Entries: entries,
		Query:   q,
		Raw:     map[string]string{"source": r.URL.Query().Get("source"), "frontend": r.URL.Query().Get("frontend"), "since": r.URL.Query().Get("since")},
	})
}

// APIV1BlockedHandler serves GET /api/v1/blocked in three formats: json (the
// default, wrapped like the other v1 responses), csv and ndjson (one object
// per line, for SIEM ingestion).
type APIV1BlockedHandler struct {
	Deps blocked.Deps
}

func (h *APIV1BlockedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q, ok := blockedQuery(r)
	if !ok {
		writeAPIJSON(w, http.StatusBadRequest, APIResponse{Error: "invalid source, since or frontend filter"})
		return
	}
	entries := blocked.Collect(h.Deps, q, time.Now())
	switch format := r.URL.Query().Get("format"); format {
	case "", "json":
		writeAPIJSON(w, http.StatusOK, APIResponse{Data: entries, Meta: map[string]any{"count": len(entries)}})
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="blocked.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"target", "sources", "frontend", "host", "reason", "denied", "first_seen", "last_seen", "expires_at", "enforced"})
		for _, e := range entries {
			_ = cw.Write(csvRow(e))
		}
		cw.Flush()
	case "ndjson":
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		enc := json.NewEncoder(w)
		for _, e := range entries {
			_ = enc.Encode(e)
		}
	default:
		writeAPIJSON(w, http.StatusBadRequest, APIResponse{Error: "format must be json, csv or ndjson"})
	}
}

func csvRow(e blocked.Entry) []string {
	expires := ""
	if e.ExpiresAt != nil {
		expires = e.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return []string{
		e.Target, joinSources(e.Sources), e.Frontend, e.Host, e.Reason, strconv.Itoa(e.Denied),
		fmtTime(e.FirstSeen), fmtTime(e.LastSeen), expires, strconv.FormatBool(e.Enforced),
	}
}

func joinSources(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ";"
		}
		out += v
	}
	return out
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
