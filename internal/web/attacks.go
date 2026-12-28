package web

import (
	"encoding/csv"
	"errors"
	"html/template"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/store"
)

// AttackStore is the part of *store.Store the attacks page reads besides the rollup.
type AttackStore interface {
	ListTopRisk(n int) ([]store.IPRisk, error)
	ListPolicyActions(status string, limit int) ([]store.PolicyAction, error)
}

// attacksShown caps the grouped list; the CSV export holds everything.
const attacksShown = 100

var (
	attackLayers   = []string{"", "ip", "geo", "geolog", "lim", "bot", "botlog", "challenge", "challengelog", "waf", "waflog"}
	attackOutcomes = []string{"", "denied", "logged"}
	attackPresets  = []string{"", "waf", "login", "risk", "logged"}
)

var errAttackFilter = errors.New("invalid filter value")

type attackFilter struct {
	Site, Path, IP, Country, Network, Layer, Outcome, Preset string
}

type attackRow struct {
	Last                                    time.Time
	IP, Country, Site, Path, Layer, Outcome string
	N                                       int
}

type attackBar struct {
	X, DeniedY, DeniedH, LoggedY, LoggedH int
	Title                                 string
}

// AttacksHandler serves the list of refused and flagged requests.
type AttacksHandler struct {
	Rollup    RollupReader
	Store     AttackStore
	Policy    interface{ Config() policy.Config }
	Templates *template.Template
	Now       func() time.Time // nil means time.Now
}

// csvCell stops a spreadsheet from reading attacker text as a formula.
func csvCell(s string) string {
	s = strings.ReplaceAll(s, ";", "%3B") // a separator in some spreadsheet locales
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func parseAttackFilter(r *http.Request, s Scope) (attackFilter, error) {
	q := r.URL.Query()
	get := func(k string) string { return strings.TrimSpace(q.Get(k)) }
	f := attackFilter{
		Site: s.Site, Path: get("path"), IP: get("ip"), Country: strings.ToUpper(get("country")),
		Network: get("network"), Layer: get("layer"), Outcome: get("outcome"), Preset: get("preset"),
	}
	if tab := q.Get("tab"); (tab != "" && tab != "manual") || s.Unknown || !slices.Contains(attackLayers, f.Layer) || !slices.Contains(attackOutcomes, f.Outcome) ||
		!slices.Contains(attackPresets, f.Preset) || (f.Country != "" && len(f.Country) != 2) ||
		len(f.Path) > 200 || len(f.Network) > 200 {
		return f, errAttackFilter
	}
	if f.IP != "" {
		f.IP = haproxylog.CanonicalIP(f.IP)
		if net.ParseIP(f.IP) == nil {
			return f, errAttackFilter
		}
	}
	return f, nil
}

func (h *AttacksHandler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// events returns the rollup events that match f, newest first.
func (h *AttacksHandler) events(f attackFilter, window time.Duration) ([]store.RollupEvent, error) {
	all, err := h.Rollup.Events(store.RollupQuery{
		From: h.now().Add(-window).Truncate(5 * time.Minute), Site: f.Site, Layer: f.Layer,
		Outcome: f.Outcome, IP: f.IP, Path: f.Path, Country: f.Country, Network: f.Network,
	}, 0)
	if err != nil || f.Preset == "" {
		return all, err
	}
	risky := map[string]bool{}
	if f.Preset == "risk" {
		top, err := h.Store.ListTopRisk(200)
		if err != nil {
			return nil, err
		}
		for _, p := range top {
			risky[p.IP] = p.State == "high_risk" || p.State == "blocked"
		}
	}
	return slices.DeleteFunc(all, func(e store.RollupEvent) bool {
		switch f.Preset {
		case "waf":
			return !strings.HasPrefix(e.Layer, "waf")
		case "login":
			p := strings.ToLower(e.Path)
			return !strings.Contains(p, "login") && !strings.Contains(p, "signin")
		case "risk":
			return !risky[e.IP]
		}
		return e.Outcome != "logged"
	}), nil
}

// attackRows folds events per source, layer, outcome and domain, biggest first.
func attackRows(events []store.RollupEvent) []attackRow {
	at := map[[4]string]int{}
	var rows []attackRow
	for _, e := range events { // newest first, so the first path seen is the latest
		k := [4]string{e.IP, e.Layer, e.Outcome, e.Site}
		i, ok := at[k]
		if !ok {
			i = len(rows)
			at[k] = i
			rows = append(rows, attackRow{Last: e.Last, IP: e.IP, Country: e.Country, Site: e.Site, Path: e.Path, Layer: layerName(e.Layer), Outcome: e.Outcome})
		}
		rows[i].N += e.N
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].N > rows[j].N })
	return rows
}

// attackBars stacks refused under flagged counts, on a chart 100 units high.
func attackBars(events []store.RollupEvent, now time.Time, window time.Duration) []attackBar {
	n, step := 12, 5*time.Minute
	switch {
	case window > 24*time.Hour:
		n, step = 56, 3*time.Hour
	case window > time.Hour:
		n, step = 48, 30*time.Minute
	}
	from := now.Add(-window)
	denied, logged := make([]int, n), make([]int, n)
	for _, e := range events {
		i := min(max(int(e.Bucket.Sub(from)/step), 0), n-1)
		if e.Outcome == "logged" {
			logged[i] += e.N
		} else {
			denied[i] += e.N
		}
	}
	top := 1
	for i := range denied {
		top = max(top, denied[i]+logged[i])
	}
	bars := make([]attackBar, n)
	for i := range bars {
		d, l := denied[i]*100/top, logged[i]*100/top
		bars[i] = attackBar{
			X: i * 10, DeniedY: 100 - d, DeniedH: d, LoggedY: 100 - d - l, LoggedH: l,
			Title: from.Add(time.Duration(i)*step).Format("02 Jan 15:04") + ": " + strconv.Itoa(denied[i]) + " ditolak, " + strconv.Itoa(logged[i]) + " dicatat",
		}
	}
	return bars
}

// scoped reads the domain, range and filters of one request, answering 400
// itself when a value is not one the form offers.
func (h *AttacksHandler) scoped(w http.ResponseWriter, r *http.Request) (Chrome, attackFilter, bool) {
	c := NewChrome(r, "security").Keeping(r, "path", "ip", "country", "network", "layer", "outcome", "preset")
	c.Ranges7 = true
	c = c.WithScope(ParseScope(r, c.Sites, "7d"))
	f, err := parseAttackFilter(r, c.Scope)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return c, f, false
	}
	return c, f, true
}

func (h *AttacksHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// Links made for the event list, which lives at /security/engine now.
	for _, k := range []string{"rule", "severity", "status", "since", "page", "wl"} {
		if q.Has(k) {
			http.Redirect(w, r, "/security/engine?"+r.URL.RawQuery, http.StatusSeeOther)
			return
		}
	}
	tab := q.Get("tab")
	c, f, ok := h.scoped(w, r)
	if !ok {
		return
	}
	events, err := h.events(f, c.Scope.Window)
	if err != nil {
		http.Error(w, "failed to load requests: "+err.Error(), http.StatusInternalServerError)
		return
	}
	pending, err := h.Store.ListPolicyActions("pending", attentionLimit)
	if err != nil {
		http.Error(w, "failed to load pending actions: "+err.Error(), http.StatusInternalServerError)
		return
	}
	rows := attackRows(events)
	total := 0
	for _, row := range rows {
		total += row.N
	}
	// Past the hourly caps a request is counted but not detailed; say so
	// where the two numbers can be compared.
	undetailed := 0
	if f.Path == "" && f.IP == "" && f.Country == "" && f.Network == "" && f.Preset == "" {
		counts, err := h.Rollup.Counts(store.RollupQuery{
			From: h.now().Add(-c.Scope.Window).Truncate(5 * time.Minute), Site: f.Site, Layer: f.Layer, Outcome: f.Outcome,
		})
		if err != nil {
			http.Error(w, "failed to load counts: "+err.Error(), http.StatusInternalServerError)
			return
		}
		for _, n := range counts {
			if n.Outcome != "passed" {
				undetailed += n.N
			}
		}
		undetailed = max(undetailed-total, 0)
	}
	export := r.URL.Query()
	export.Del("tab")
	u, _ := auth.UserFromContext(r.Context())
	renderTemplate(w, h.Templates, "attacks.html", struct {
		Chrome
		Filter                 attackFilter
		Tab, Notice, ExportURL string
		PendingReturn          string
		Requests, Incidents    int
		Undetailed             int
		Rows                   []attackRow
		Bars                   []attackBar
		ChartWidth             int
		Attention              attention
		CanDecide, KillSwitch  bool
	}{
		Chrome: c, Filter: f, Tab: tab, Notice: takeFlash(w, r), ExportURL: "/security/export.csv?" + export.Encode(),
		PendingReturn: "/security?tab=manual", Requests: total, Incidents: len(rows), Undetailed: undetailed,
		Rows: rows[:min(len(rows), attacksShown)], Bars: attackBars(events, h.now(), c.Scope.Window),
		ChartWidth: 10 * len(attackBars(nil, h.now(), c.Scope.Window)),
		Attention:  attention{Pending: pending}, CanDecide: u.Role.Can(store.CapRuntimeControl),
		KillSwitch: h.Policy != nil && h.Policy.Config().KillSwitch,
	})
}

// Export serves GET /security/export.csv with the same filters as the page.
func (h *AttacksHandler) Export(w http.ResponseWriter, r *http.Request) {
	c, f, ok := h.scoped(w, r)
	if !ok {
		return
	}
	events, err := h.events(f, c.Scope.Window)
	if err != nil {
		http.Error(w, "failed to load requests: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="serangan.csv"`)
	out := csv.NewWriter(w)
	_ = out.Write([]string{"waktu", "IP", "negara", "domain", "path", "lapisan", "hasil", "jumlah"})
	for _, e := range events {
		_ = out.Write([]string{
			e.Last.Format(time.RFC3339), csvCell(e.IP), csvCell(e.Country), csvCell(e.Site), csvCell(e.Path),
			layerName(e.Layer), e.Outcome, strconv.Itoa(e.N),
		})
	}
	out.Flush()
}
