package web

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/waf"
)

// RollupReader is the part of *store.Store the Ringkasan and Serangan pages read.
type RollupReader interface {
	Counts(store.RollupQuery) ([]store.RollupCount, error)
	Total(store.RollupQuery) (int, error)
	Top(dim string, q store.RollupQuery, limit int) ([]store.TopValue, error)
	Events(q store.RollupQuery, limit int) ([]store.RollupEvent, error)
	RollupState() (store.RollupState, error)
}

// layerNames are the layers in the order a request meets them. Layers with no
// code are not built yet.
var layerNames = []struct{ Code, Name string }{
	{"ip", "Daftar IP"},
	{"geo", "Negara dan jaringan"},
	{"bot", "Bot dan AI"},
	{"challenge", "Cek browser"},
	{"waf", "Deteksi serangan"},
	{"lim", "Batas permintaan"}, // per pool, in the backend: after every frontend rule
}

// layersInOrder is layerNames as this config runs them. connect-waf.sh puts
// the WAF right after the Host capture, ahead of the other frontend rules.
func layersInOrder(content string) []struct{ Code, Name string } {
	out := slices.Clone(layerNames)
	waf := strings.Index(content, haproxycfg.WAFBegin)
	ip := strings.Index(content, haproxycfg.BlocklistBegin)
	if waf < 0 || ip < 0 || waf > ip {
		return out
	}
	i := slices.IndexFunc(out, func(l struct{ Code, Name string }) bool { return l.Code == "waf" })
	w := out[i]
	return slices.Insert(slices.Delete(out, i, i+1), 0, w)
}

func layerName(code string) string {
	code = strings.TrimSuffix(code, "log") // waflog and geolog only record
	for _, l := range layerNames {
		if l.Code == code && code != "" {
			return l.Name
		}
	}
	return code
}

// summaryTabs are the top lists; the ip list is for view_security only.
var summaryTabs = []struct{ Key, Title string }{
	{"ip", "IP"}, {"network", "Network"}, {"country", "Country"},
	{"site", "Sites"}, {"page", "Page"}, {"rule", "Rule"},
}

type layerCard struct {
	Code, Name, Link string
	State            string // "on", "watch" (logs only) or "off"
	N, Flagged       int
	Pct              float64
	Selected         bool
}

type summaryRow struct {
	Value string
	N     int
	Pct   float64
	Width int // bar length, 0-100
}

type summaryTab struct {
	Key, Title, Link string
	Current          bool
}

type summaryView struct {
	CSRFToken   string
	Notice      string
	Period      string // "1 jam", "24 jam" or "7 hari"
	Total       int
	Stopped     int
	StoppedPct  float64
	Marks       bool // layer logging is on
	CanMark     bool
	MarksSince  string
	CanSecurity bool
	Layers      []layerCard
	Sources     []summaryRow // where requests come from
	Tabs        []summaryTab
	Rows        []summaryRow
	TopKey      string
	Events      []liveEvent
	GeoOff      bool
	TwoHours    bool   // the top lists cover two hours
	LiveSite    string // what /api/traffic/live is asked for
	LiveLayer   string
	Curves      []string // one line from each source to the first layer
	Failed      bool
}

type liveEvent struct {
	Time, IP, Country, Site, Path, Layer, Outcome string
	N                                             int
}

// SummaryBuilder fills the Ringkasan view from the rollup.
type SummaryBuilder struct {
	Rollup RollupReader
	Config ConfigStore
	GeoOn  bool
	Now    func() time.Time // nil means time.Now
}

func (b *SummaryBuilder) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// layerStates reads from the active config which layers are doing something.
func layerStates(content string) map[string]string {
	cfg := haproxycfg.Parse(content)
	limited := false
	for _, p := range cfg.Pools {
		limited = limited || p.RateLimit != nil
	}
	anyOf := func(m map[string]bool) bool {
		for _, v := range m {
			if v {
				return true
			}
		}
		return false
	}
	out := map[string]string{}
	if anyOf(haproxycfg.BlocklistEnforced(content, BlocklistFrontends)) || limited {
		out["ip"] = "on"
	}
	if limited {
		out["lim"] = "on"
	}
	switch deny, watch := haproxycfg.CrawlerRules(content); {
	case deny || anyOf(haproxycfg.TrapsEnabled(content, BlocklistFrontends)):
		out["bot"] = "on"
	case watch:
		out["bot"] = "watch"
	}
	switch on, watch := haproxycfg.ChallengeRules(content); {
	case on:
		out["challenge"] = "on"
	case watch:
		out["challenge"] = "watch"
	}
	switch haproxycfg.GeoMode(content) {
	case "deny":
		out["geo"] = "on"
	case "log":
		out["geo"] = "watch"
	}
	if st := waf.Installed(content); st.Filter {
		out["waf"] = "watch"
		if st.Blocking {
			out["waf"] = "on"
		}
	}
	return out
}

func percent(n, of int) float64 {
	if of == 0 {
		return 0
	}
	return float64(n) * 100 / float64(of)
}

// rows turns a top list into table rows, percentages of total.
func summaryRows(values []store.TopValue, total int) []summaryRow {
	out := make([]summaryRow, len(values))
	for i, v := range values {
		out[i] = summaryRow{Value: v.Value, N: v.N, Pct: percent(v.N, total), Width: v.N * 100 / max(1, values[0].N)}
	}
	return out
}

func (b *SummaryBuilder) window(s Scope) (counts, lists store.RollupQuery) {
	from := b.now().Add(-s.Window)
	counts = store.RollupQuery{From: from.Truncate(5 * time.Minute), Site: s.Site}
	// The top lists are kept per hour.
	lists = store.RollupQuery{From: from.Truncate(time.Hour), Site: s.Site}
	return counts, lists
}

// Build returns the view for one request.
func (b *SummaryBuilder) Build(r *http.Request, c Chrome) *summaryView {
	s := c.Scope
	layer := r.URL.Query().Get("layer")
	if !slices.ContainsFunc(layerNames, func(l struct{ Code, Name string }) bool { return l.Code != "" && l.Code == layer }) {
		layer = ""
	}
	v := &summaryView{
		CSRFToken: c.CSRFToken, CanSecurity: c.User.Role.Can(store.CapViewSecurity),
		CanMark: c.User.Role.Can(store.CapManageConfig), Period: "1 jam", TwoHours: s.Range == "1h", GeoOff: !b.GeoOn,
	}
	switch s.Range {
	case "24h":
		v.Period = "24 jam"
	case "7d":
		v.Period = "7 hari"
	}

	content := ""
	if b.Config != nil {
		if text, err := b.Config.Active(); err == nil {
			content = text
		}
	}
	v.Marks = haproxycfg.HasLayerMarks(content)

	counts, lists := b.window(s)
	all, err := b.Rollup.Counts(counts)
	if err != nil {
		v.Failed = true
		return v
	}
	denied, flagged := map[string]int{}, map[string]int{}
	sites := map[string]int{}
	for _, n := range all {
		v.Total += n.N
		switch n.Outcome {
		case "denied":
			denied[n.Layer] += n.N
			if layer == "" || n.Layer == layer {
				v.Stopped += n.N
				sites[n.Site] += n.N
			}
		case "logged":
			flagged[strings.TrimSuffix(n.Layer, "log")] += n.N
		}
	}
	v.StoppedPct = percent(v.Stopped, v.Total)
	if st, err := b.Rollup.RollupState(); err == nil && !st.MarksSince.IsZero() {
		v.MarksSince = st.MarksSince.Format("02 Jan 15:04")
	}

	states := layerStates(content)
	link := func(params ...string) string {
		q := url.Values{}
		if s.Site != "" {
			q.Set("site", s.Site)
		}
		if s.Range != "24h" {
			q.Set("range", s.Range)
		}
		for i := 0; i+1 < len(params); i += 2 {
			if params[i+1] != "" {
				q.Set(params[i], params[i+1])
			}
		}
		if len(q) == 0 {
			return "/"
		}
		return "/?" + q.Encode()
	}
	topKey := r.URL.Query().Get("top")
	for _, l := range layersInOrder(content) {
		card := layerCard{Code: l.Code, Name: l.Name, State: "off"}
		if st := states[l.Code]; l.Code != "" && st != "" {
			card.State = st
		}
		if l.Code != "" {
			card.N, card.Flagged = denied[l.Code], flagged[l.Code]
			card.Pct = percent(card.N, v.Total)
			card.Selected = layer == l.Code
			next := l.Code
			if card.Selected {
				next = ""
			}
			card.Link = link("layer", next, "top", topKey)
		}
		v.Layers = append(v.Layers, card)
	}

	if countries, err := b.Rollup.Top("country", lists, 1000); err == nil && len(countries) > 0 {
		total := 0
		for _, c := range countries {
			total += c.N
		}
		if len(countries) > 4 {
			rest := 0
			for _, c := range countries[4:] {
				rest += c.N
			}
			countries = append(countries[:4:4], store.TopValue{Value: "Lainnya", N: rest})
		}
		v.Sources = summaryRows(countries, total)
		v.Curves = flowCurves(len(v.Sources))
	}

	lists.Outcome, lists.Layer = "denied", layer
	for _, t := range summaryTabs {
		if t.Key == "ip" && !v.CanSecurity {
			continue
		}
		if topKey == t.Key || (v.TopKey == "" && topKey == "") {
			v.TopKey = t.Key
		}
		v.Tabs = append(v.Tabs, summaryTab{Key: t.Key, Title: t.Title, Link: link("layer", layer, "top", t.Key)})
	}
	if v.TopKey == "" {
		v.TopKey = v.Tabs[0].Key
	}
	for i := range v.Tabs {
		v.Tabs[i].Current = v.Tabs[i].Key == v.TopKey
	}
	var top []store.TopValue
	if v.TopKey == "site" {
		for name, n := range sites {
			if name != "" {
				top = append(top, store.TopValue{Value: name, N: n})
			}
		}
		sort.Slice(top, func(i, j int) bool {
			return top[i].N > top[j].N || (top[i].N == top[j].N && top[i].Value < top[j].Value)
		})
		top = top[:min(len(top), 8)]
		v.Rows = summaryRows(top, v.Stopped)
	} else if values, err := b.Rollup.Top(v.TopKey, lists, 100000); err == nil {
		// The list covers whole hours, so its shares are of the list itself.
		total := 0
		for _, t := range values {
			total += t.N
		}
		v.Rows = summaryRows(values[:min(len(values), 8)], total)
	}

	if v.CanSecurity {
		v.LiveSite, v.LiveLayer = s.Site, layer
		v.Events = b.live(s.Site, layer)
	}
	return v
}

// flowCurves draws one path per source in a box 100 wide and 36 high: each
// starts above its own equal column and they meet at the middle.
func flowCurves(n int) []string {
	out := make([]string, n)
	for i := range out {
		x := (float64(i) + .5) * 100 / float64(n)
		out[i] = fmt.Sprintf("M%.1f 0C%.1f 22 50 14 50 36", x, x)
	}
	return out
}

// live returns the newest refused and flagged requests of the last day.
func (b *SummaryBuilder) live(site, layer string) []liveEvent {
	events, err := b.Rollup.Events(store.RollupQuery{From: b.now().Add(-24 * time.Hour), Site: site, Layer: layer}, 15)
	if err != nil {
		return nil
	}
	out := make([]liveEvent, len(events))
	for i, e := range events {
		out[i] = liveEvent{
			Time: e.Last.Format("15:04:05"), IP: e.IP, Country: e.Country, Site: e.Site, Path: e.Path,
			Layer: layerName(e.Layer), Outcome: e.Outcome, N: e.N,
		}
	}
	return out
}
