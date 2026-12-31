package web

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

var sumNow = time.Date(2026, time.September, 25, 9, 10, 0, 0, time.Local)

func rollupStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	at := sumNow.Add(-5 * time.Minute)
	hour := at.Truncate(time.Hour)
	b := store.RollupBatch{
		Counts: []store.RollupCount{
			{Bucket: at, Site: "a.id", Outcome: "passed", N: 70},
			{Bucket: at, Site: "a.id", Layer: "ip", Outcome: "denied", N: 20},
			{Bucket: at, Site: "b.id", Layer: "lim", Outcome: "denied", N: 10},
		},
		Events: []store.RollupEvent{{Bucket: at, Last: at, Site: "a.id", IP: "203.0.113.9", Layer: "ip", Path: "/x", Outcome: "denied", N: 20}},
	}
	for i, c := range []string{"ID", "US", "NL", "SG", "DE", "FR"} {
		b.Top = append(b.Top, store.RollupTop{Hour: hour, Site: "a.id", Dim: "country", Value: c, Outcome: "denied", Layer: "ip", N: 10 - i})
	}
	b.Top = append(b.Top, store.RollupTop{Hour: hour, Site: "a.id", Dim: "ip", Value: "203.0.113.9", Outcome: "denied", Layer: "ip", N: 20})
	if err := db.SaveRollup(b, store.RollupState{FileID: "x"}); err != nil {
		t.Fatal(err)
	}
	return db
}

func buildSummary(t *testing.T, target string, role store.Role, marked, geo bool) *summaryView {
	t.Helper()
	cfg := "frontend http_in\n    bind :80\n    default_backend web\n\nbackend web\n    server a 10.0.0.2:80\n"
	cfg, _, err := haproxycfg.EnsureBlocklistDeny(cfg, []string{"http_in"})
	if err != nil {
		t.Fatal(err)
	}
	if marked {
		if cfg, err = haproxycfg.EnsureLayerMarks(cfg, []string{"http_in"}); err != nil {
			t.Fatal(err)
		}
	}
	b := &SummaryBuilder{Rollup: rollupStore(t), Config: activeOnly{text: cfg}, GeoOn: geo, Now: func() time.Time { return sumNow }}
	r := httptest.NewRequest("GET", target, nil)
	c := Chrome{Active: "dashboard", User: store.User{Role: role}}.WithScope(ParseScope(r, []string{"a.id"}, "7d"))
	return b.Build(r, c)
}

func TestSummaryCountsAndLayers(t *testing.T) {
	v := buildSummary(t, "/?range=1h", store.RoleSuperAdmin, true, true)
	if v.Total != 100 || v.Stopped != 30 || v.Period != "1 jam" || !v.TwoHours {
		t.Fatalf("%+v", v)
	}
	states := map[string]string{}
	for _, l := range v.Layers {
		states[l.Name] = l.State
	}
	if states["Daftar IP"] != "on" || states["Negara dan jaringan"] != "off" || states["Cek browser"] != "off" || states["Batas permintaan"] != "off" {
		t.Fatalf("states %v", states)
	}
	if len(v.Sources) != 5 || v.Sources[4].Value != "Lainnya" || v.Sources[4].N != 11 {
		t.Fatalf("sources %+v", v.Sources)
	}
	if len(v.Events) != 1 || v.Events[0].Layer != "Daftar IP" {
		t.Fatalf("events %+v", v.Events)
	}
}

func TestSummaryLayerFilter(t *testing.T) {
	v := buildSummary(t, "/?layer=lim&top=site", store.RoleSuperAdmin, true, true)
	if v.Total != 100 || v.Stopped != 10 || len(v.Events) != 0 {
		t.Fatalf("%+v", v)
	}
	if len(v.Rows) != 1 || v.Rows[0].Value != "b.id" {
		t.Fatalf("rows %+v", v.Rows)
	}
}

func TestSummaryViewerSeesNoAddresses(t *testing.T) {
	v := buildSummary(t, "/?top=ip", store.RoleViewer, true, true)
	if v.CanSecurity || v.CanMark || len(v.Events) != 0 || v.LiveSite != "" || v.TopKey == "ip" {
		t.Fatalf("%+v", v)
	}
	for _, tab := range v.Tabs {
		if tab.Key == "ip" {
			t.Fatal("ip tab offered")
		}
	}
	for _, row := range v.Rows {
		if strings.Contains(row.Value, "203.0.113") {
			t.Fatal("address shown")
		}
	}
}

func TestSummaryWithoutMarksAndGeo(t *testing.T) {
	v := buildSummary(t, "/?range=7d", store.RoleSuperAdmin, false, false)
	if v.Marks || !v.GeoOff || v.TwoHours || v.Period != "7 hari" || v.Total != 100 {
		t.Fatalf("%+v", v)
	}
}

func TestSevenDaysOnlyWhereOffered(t *testing.T) {
	r := httptest.NewRequest("GET", "/logs?range=7d", nil)
	if s := ParseScope(r, nil); s.Range != "24h" {
		t.Fatalf("range %q", s.Range)
	}
	c := Chrome{Active: "dashboard"}.WithScope(ParseScope(r, nil, "7d"))
	if got := c.RangeLink("1h"); got != "/?range=1h" {
		t.Fatalf("range link %q", got)
	}
	if got := c.SiteLink("a.id"); got != "/?range=7d&site=a.id" {
		t.Fatalf("site link %q", got)
	}
}

// The lists cover up to two clock hours, so shares are of the list itself.
func TestSummaryListShares(t *testing.T) {
	db := rollupStore(t)
	old := sumNow.Add(-65 * time.Minute)
	if err := db.SaveRollup(store.RollupBatch{Top: []store.RollupTop{
		{Hour: old.Truncate(time.Hour), Site: "a.id", Dim: "ip", Value: "198.51.100.7", Outcome: "denied", Layer: "ip", N: 980},
	}}, store.RollupState{FileID: "z"}); err != nil {
		t.Fatal(err)
	}
	b := &SummaryBuilder{Rollup: db, Config: activeOnly{}, Now: func() time.Time { return sumNow }}
	r := httptest.NewRequest("GET", "/?top=ip", nil)
	c := Chrome{Active: "dashboard", User: store.User{Role: store.RoleSuperAdmin}}.WithScope(ParseScope(r, nil, "7d"))
	v := b.Build(r, c)
	if len(v.Rows) != 2 || v.Rows[0].Pct != 98 || v.Rows[1].Pct != 2 {
		t.Fatalf("%+v", v.Rows)
	}
}

func TestSummaryGeoCard(t *testing.T) {
	for mode, want := range map[string]string{"off": "off", "log": "watch", "deny": "on"} {
		cfg, err := haproxycfg.SetGeoRules("frontend http_in\n    bind :80\n", []string{"http_in"}, geoRulesOf(mode))
		if err != nil {
			t.Fatal(err)
		}
		if got := layerStates(cfg)["geo"]; got != strings.TrimPrefix(want, "off") {
			t.Errorf("mode %s: state %q", mode, got)
		}
	}
	v := buildSummary(t, "/?layer=geo", store.RoleSuperAdmin, true, true)
	for _, l := range v.Layers {
		if l.Name == "Negara dan jaringan" && (l.Code != "geo" || !l.Selected) {
			t.Errorf("card %+v", l)
		}
	}
	if layerName("geolog") != "Negara dan jaringan" {
		t.Error("layerName", layerName("geolog"))
	}
}

func TestAttackFilterAcceptsGeo(t *testing.T) {
	for _, layer := range []string{"geo", "geolog"} {
		r := httptest.NewRequest("GET", "/security?layer="+layer, nil)
		if _, err := parseAttackFilter(r, ParseScope(r, nil, "7d")); err != nil {
			t.Errorf("%s: %v", layer, err)
		}
	}
}

// The diagram must list the layers as HAProxy runs them: the per-pool limit
// lives in the backend, after every frontend rule.
func TestLayerOrder(t *testing.T) {
	front := "frontend http_in\n    bind :80\n"
	for name, c := range map[string]struct{ cfg, want string }{
		"no waf":                   {front, "ip geo bot challenge waf lim"},
		"waf before routing":       {front + haproxycfg.BlocklistBegin + "\n" + haproxycfg.WAFBegin + "\n", "ip geo bot challenge waf lim"},
		"waf right after the host": {front + haproxycfg.WAFBegin + "\n" + haproxycfg.BlocklistBegin + "\n", "waf ip geo bot challenge lim"},
	} {
		var got []string
		for _, l := range layersInOrder(c.cfg) {
			got = append(got, l.Code)
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: %q, want %q", name, s, c.want)
		}
	}
}

func geoRulesOf(mode string) []haproxycfg.GeoRule {
	if mode == "off" {
		return nil
	}
	return []haproxycfg.GeoRule{{ID: 1, Action: mode, Match: "list", File: haproxycfg.GeoFile}}
}
