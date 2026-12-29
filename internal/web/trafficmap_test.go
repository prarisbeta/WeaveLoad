package web

import (
	"errors"
	"html/template"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

type mapRollup struct {
	countries map[string][]store.TopValue // by outcome
	totals    map[string]int
	err       error
}

func (m mapRollup) Counts(q store.RollupQuery) ([]store.RollupCount, error) {
	return []store.RollupCount{{N: m.totals[q.Outcome]}}, m.err
}
func (m mapRollup) Total(q store.RollupQuery) (int, error) { return m.totals[q.Outcome], m.err }
func (m mapRollup) Top(_ string, q store.RollupQuery, _ int) ([]store.TopValue, error) {
	return m.countries[q.Outcome], m.err
}
func (m mapRollup) Events(store.RollupQuery, int) ([]store.RollupEvent, error) { return nil, nil }
func (m mapRollup) RollupState() (store.RollupState, error)                    { return store.RollupState{}, nil }

func testMap(r RollupReader) *TrafficMap {
	return &TrafficMap{Rollup: r, GeoOn: true, World: []WorldShape{
		{Code: "ID", Continent: "Asia", Path: "M1 1Z"},
		{Code: "SG", Continent: "Asia", Path: "M2 2Z"},
		{Code: "US", Continent: "North America", Path: "M3 3Z"},
	}}
}

func TestHeatLevel(t *testing.T) {
	for _, c := range []struct{ n, max, want int }{{0, 100000, 0}, {1, 100000, 1}, {3, 100000, 1}, {100000, 100000, 5}, {1, 1, 5}, {0, 0, 0}} {
		if got := heatLevel(c.n, c.max); got != c.want {
			t.Errorf("heatLevel(%d, %d) = %d, want %d", c.n, c.max, got, c.want)
		}
	}
}

func TestMapCountsAndContinents(t *testing.T) {
	m := testMap(mapRollup{
		countries: map[string][]store.TopValue{
			"":       {{Value: "ID", N: 90}, {Value: "US", N: 6}, {Value: "XX", N: 3}, {Value: "", N: 1}},
			"denied": {{Value: "US", N: 6}},
		},
		totals: map[string]int{"": 120, "denied": 6},
	})
	v := m.build(Scope{Range: "1h", Window: time.Hour}, "")
	if v.Unlocated != 21 { // 120 counted, 99 with a country
		t.Errorf("unlocated = %d, want 21", v.Unlocated)
	}
	if len(v.Rows) != 3 || v.Rows[0].Code != "ID" || v.Rows[0].Name != "Indonesia" || v.Rows[2].Name != "XX" {
		t.Errorf("rows = %+v", v.Rows)
	}
	if len(v.Shapes) != 3 || v.Shapes[0].Level != 5 || v.Shapes[1].Level != 0 || v.Shapes[2].Level == 0 {
		t.Errorf("shapes = %+v", v.Shapes)
	}
	denied := m.build(Scope{Range: "1h", Window: time.Hour}, "denied")
	if denied.Filter != "denied" || len(denied.Rows) != 1 || denied.Unlocated != 0 {
		t.Errorf("denied = %+v", denied)
	}
	if bad := m.build(Scope{Range: "1h"}, "zzz"); bad.Filter != "" || len(bad.Rows) != 3 {
		t.Errorf("bad filter = %q, %d rows", bad.Filter, len(bad.Rows))
	}
}

func TestMapStates(t *testing.T) {
	empty := testMap(mapRollup{}).build(Scope{Range: "1h"}, "")
	if !empty.Empty || empty.Failed || !empty.MarksOff || empty.GeoOff {
		t.Errorf("empty = %+v", empty)
	}
	if v := testMap(mapRollup{err: errors.New("x")}).build(Scope{}, ""); !v.Failed {
		t.Error("read error must be reported")
	}
	off := testMap(mapRollup{})
	off.GeoOn = false
	if v := off.build(Scope{}, ""); !v.GeoOff || len(v.Shapes) != 0 {
		t.Errorf("geo off = %+v", v)
	}
}

func TestMapTiles(t *testing.T) {
	m := testMap(mapRollup{
		countries: map[string][]store.TopValue{"": {{Value: "ID", N: 90}, {Value: "US", N: 6}}},
		totals:    map[string]int{"": 120},
	})
	v := m.build(Scope{Range: "1h", Site: "a.id"}, "")
	var names []string
	for _, c := range v.Tiles {
		names = append(names, c.Value)
	}
	if got := strings.Join(names, ","); got != "Amerika Utara,Amerika Selatan,Eropa,Afrika,Asia,Oseania" {
		t.Fatalf("tiles = %s", got)
	}
	if v.Tiles[0].N != 6 || v.Tiles[4].N != 90 || v.Tiles[1].N != 0 || v.Top != "Asia" || v.Total != 120 || v.Site != "a.id" {
		t.Errorf("%+v", v)
	}
	if empty := testMap(mapRollup{}).build(Scope{}, ""); empty.Top != "" || len(empty.Tiles) != 6 {
		t.Errorf("empty = %q %d", empty.Top, len(empty.Tiles))
	}
}

func TestMapCanLive(t *testing.T) {
	h := &TrafficHandler{
		LogPath:   filepath.Join(t.TempDir(), "haproxy.log"),
		Templates: template.Must(template.New("traffic.html").Parse(`{{.Origin.CanLive}}`)),
		Map:       testMap(mapRollup{}),
	}
	for role, want := range map[store.Role]string{store.RoleViewer: "false", store.RoleSuperAdmin: "true"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, tmRequest("GET", "/traffic", role, nil))
		if w.Body.String() != want {
			t.Errorf("%s: %q, want %q", role, w.Body, want)
		}
	}
}
