package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

const geoRulesKey = "geo_rules"

// GeoRuleSetting is one rule as the admin chose it.
type GeoRuleSetting struct {
	haproxycfg.GeoRule
	Countries []string `json:"countries,omitempty"`
	ASNs      []uint   `json:"asns,omitempty"`
	Ranges    int      `json:"ranges"`
}

// GeoRules is every rule, and what the last rebuild did.
type GeoRules struct {
	NextID int `json:"next_id"`
	// Legacy means the config still names the single list of the old setting.
	Legacy  bool             `json:"legacy,omitempty"`
	Rules   []GeoRuleSetting `json:"rules,omitempty"`
	BuiltAt time.Time        `json:"built_at"`
	Error   string           `json:"error,omitempty"` // why the last rebuild kept the old lists
}

// rules reads the stored rules, or the old single setting as one rule. Only a
// missing key counts as empty: an unreadable one must not remove every rule.
func (g *GeoBlock) rules() (GeoRules, error) {
	all := GeoRules{NextID: 1}
	if g.Settings == nil {
		return all, nil
	}
	read := func(key string, v any) (bool, error) {
		raw, err := g.Settings.GetSetting(key)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		if err == nil {
			err = json.Unmarshal([]byte(raw), v)
		}
		if err != nil {
			return false, fmt.Errorf("aturan tersimpan tidak bisa dibaca: %w", err)
		}
		return true, nil
	}
	if found, err := read(geoRulesKey, &all); found || err != nil {
		return all, err
	}
	var old GeoBlockSetting
	found, err := read(geoSettingKey, &old)
	if err != nil || !found || (old.Mode != "log" && old.Mode != "deny") {
		return all, err
	}
	return GeoRules{
		NextID: 2, Legacy: true, BuiltAt: old.BuiltAt, Error: old.Error,
		Rules: []GeoRuleSetting{{
			GeoRule:   haproxycfg.GeoRule{ID: 1, Action: old.Mode, Match: "list"},
			Countries: old.Countries, ASNs: old.ASNs, Ranges: old.Ranges,
		}},
	}, nil
}

func (g *GeoBlock) keepRules(all GeoRules) error {
	raw, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return g.Settings.SetSetting(geoRulesKey, string(raw))
}

// listFile is where the ranges of a rule live, next to ListPath.
func (g *GeoBlock) listFile(all GeoRules, id int) string {
	if all.Legacy && id == 1 {
		return g.ListPath
	}
	return filepath.Join(filepath.Dir(g.ListPath), fmt.Sprintf("geo_%d.lst", id))
}
