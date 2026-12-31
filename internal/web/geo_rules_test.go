package web

import (
	"path/filepath"
	"testing"
)

func TestGeoRulesEmpty(t *testing.T) {
	f := newGeoFixture(t)
	all, err := f.g.rules()
	if err != nil || all.NextID != 1 || len(all.Rules) != 0 {
		t.Fatalf("%+v %v", all, err)
	}
}

func TestGeoRulesMigration(t *testing.T) {
	f := newGeoFixture(t)
	f.settings[geoSettingKey] = `{"mode":"deny","countries":["ID"],"asns":[64500],"ranges":2}`
	all, err := f.g.rules()
	if err != nil || len(all.Rules) != 1 || all.NextID != 2 || !all.Legacy {
		t.Fatalf("%+v %v", all, err)
	}
	r := all.Rules[0]
	if r.ID != 1 || r.Action != "deny" || r.Match != "list" || r.Pools != nil || r.Ranges != 2 ||
		len(r.Countries) != 1 || r.Countries[0] != "ID" || len(r.ASNs) != 1 || r.ASNs[0] != 64500 {
		t.Errorf("rule %+v", r)
	}
	if got := f.g.listFile(all, 1); got != f.g.ListPath {
		t.Errorf("file %s", got)
	}
}

func TestGeoRulesMigrationOff(t *testing.T) {
	f := newGeoFixture(t)
	f.settings[geoSettingKey] = `{"mode":"off","countries":["ID"]}`
	if all, err := f.g.rules(); err != nil || len(all.Rules) != 0 {
		t.Fatalf("%+v %v", all, err)
	}
}

func TestGeoRulesStoredWins(t *testing.T) {
	f := newGeoFixture(t)
	f.settings[geoSettingKey] = `{"mode":"deny","countries":["ID"]}`
	f.settings[geoRulesKey] = `{"next_id":5,"rules":[{"id":4,"action":"log","match":"rest"}]}`
	all, err := f.g.rules()
	if err != nil || len(all.Rules) != 1 || all.Rules[0].ID != 4 || all.NextID != 5 {
		t.Fatalf("%+v %v", all, err)
	}
	if got, want := f.g.listFile(all, 4), filepath.Join(filepath.Dir(f.g.ListPath), "geo_4.lst"); got != want {
		t.Errorf("file %s", got)
	}
}

func TestGeoRulesUnreadable(t *testing.T) {
	f := newGeoFixture(t)
	f.settings[geoRulesKey] = "{"
	if _, err := f.g.rules(); err == nil {
		t.Fatal("accepted")
	}
}
