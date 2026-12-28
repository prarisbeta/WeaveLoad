package web

import (
	"errors"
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
	got := map[string]int{}
	for _, c := range v.Continents {
		got[c.Value] = c.N
	}
	if got["Asia"] != 90 || got["Amerika Utara"] != 6 || got["Lainnya"] != 3 {
		t.Errorf("continents = %v", got)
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

type liveRollup struct{ mapRollup }

func (liveRollup) Events(store.RollupQuery, int) ([]store.RollupEvent, error) {
	return []store.RollupEvent{{IP: "192.0.2.9", Country: "SG", Outcome: "denied", Layer: "geo", N: 1}}, nil
}

func TestMapLive(t *testing.T) {
	m := testMap(liveRollup{})
	v := m.build(Scope{Range: "1h"}, "")
	m.addLive(v, "a.id", false)
	if v.LiveURL != "" || len(v.Events) != 0 {
		t.Errorf("without view_security: %+v", v)
	}
	m.addLive(v, "a.id", true)
	if v.LiveURL != "/api/summary/live?site=a.id" || len(v.Events) != 1 || v.Events[0].IP != "192.0.2.9" {
		t.Errorf("live = %q %+v", v.LiveURL, v.Events)
	}
}
