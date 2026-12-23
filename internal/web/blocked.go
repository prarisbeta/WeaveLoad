package web

import (
	"encoding/csv"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/blocked"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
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
	// Config, when set, tells the page whether the block test is installed.
	Config ConfigStore
	// FirewallSync, when set, reports whether this host may also drop blocked
	// addresses before HAProxy sees them.
	FirewallSync func() bool
}

// probeInstall is what the page needs to know about the block test: whether it
// can be installed (every public frontend has the blocklist rule) and whether
// it is.
type probeInstall struct{ Known, Ready, Installed bool }

func probeInstallState(cfg ConfigStore) probeInstall {
	if cfg == nil {
		return probeInstall{}
	}
	content, err := cfg.Active()
	if err != nil {
		return probeInstall{}
	}
	states := haproxycfg.ProbeStates(content, BlocklistFrontends)
	if len(states) == 0 {
		return probeInstall{}
	}
	p := probeInstall{Known: true, Ready: true, Installed: true}
	for _, s := range states {
		p.Ready = p.Ready && s.Blocklist
		p.Installed = p.Installed && s.Blocklist && s.Probe
	}
	return p
}

func (h *BlockedPage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q, ok := blockedQuery(r)
	if !ok {
		http.Error(w, "filter tidak dikenal", http.StatusBadRequest)
		return
	}
	entries := blocked.Collect(h.Deps, q, time.Now())
	u, _ := auth.UserFromContext(r.Context())
	renderTemplate(w, h.Templates, "blocked.html", struct {
		Chrome
		Entries      []blocked.Entry
		Query        blocked.Query
		Notice       string
		Summary      string
		Probe        probeInstall
		CanConfig    bool
		CanRun       bool
		FirewallSync bool
		Raw          map[string]string
	}{
		Chrome:       NewChrome(r, "blocked"),
		Entries:      entries,
		Query:        q,
		Notice:       takeFlash(w, r),
		Summary:      proofSummary(entries),
		Probe:        probeInstallState(h.Config),
		CanConfig:    u.Role.Can(store.CapManageConfig),
		CanRun:       u.Role.Can(store.CapRuntimeControl),
		FirewallSync: h.FirewallSync != nil && h.FirewallSync(),
		Raw:          map[string]string{"source": r.URL.Query().Get("source"), "frontend": r.URL.Query().Get("frontend"), "since": r.URL.Query().Get("since")},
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
		_ = cw.Write([]string{"target", "sources", "frontend", "host", "reason", "denied", "first_seen", "last_seen", "expires_at", "enforced", "proof_status", "proof_checked_at"})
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
	checked := ""
	if e.ProofCheckedAt != nil {
		checked = fmtTime(*e.ProofCheckedAt)
	}
	return []string{
		e.Target, joinSources(e.Sources), e.Frontend, e.Host, e.Reason, strconv.Itoa(e.Denied),
		fmtTime(e.FirstSeen), fmtTime(e.LastSeen), expires, strconv.FormatBool(e.Enforced),
		e.ProofStatus, checked,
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
