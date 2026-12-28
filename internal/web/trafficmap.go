package web

import (
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

// TrafficMap fills the "Asal permintaan" panel of the traffic page.
type TrafficMap struct {
	Rollup RollupReader
	Config ConfigStore
	GeoOn  bool
	World  []WorldShape
	Now    func() time.Time // nil means time.Now
}

type mapLink struct {
	Name, URL string
	On        bool
}

type mapShape struct {
	Code, Name, Path string
	N, Level         int
}

type mapRow struct {
	Code, Name string
	N          int
	Pct        float64
}

type mapLegend struct{ Level, From int }

type mapView struct {
	Filter     string // "", "denied" or "logged"
	Links      []mapLink
	Shapes     []mapShape
	Legend     []mapLegend
	Rows       []mapRow
	Continents []summaryRow
	Unlocated  int
	TwoHours   bool // a one hour range reads two hourly buckets

	GeoOff, Empty, Failed, MarksOff bool

	LiveURL string // empty when the viewer may not see addresses
	Events  []liveEvent
}

// addLive adds the newest refused and logged requests, which carry addresses.
func (m *TrafficMap) addLive(v *mapView, site string, canSecurity bool) {
	if !canSecurity {
		return
	}
	v.LiveURL = "/api/summary/live?" + url.Values{"site": {site}}.Encode()
	v.Events = (&SummaryBuilder{Rollup: m.Rollup, Now: m.Now}).live(site, "")
}

var mapFilters = []struct{ Value, Name string }{{"", "Semua"}, {"denied", "Ditolak"}, {"logged", "Dicatat"}}

var continentNames = map[string]string{
	"Africa": "Afrika", "Asia": "Asia", "Europe": "Eropa", "North America": "Amerika Utara",
	"South America": "Amerika Selatan", "Oceania": "Oseania", "Antarctica": "Antarktika",
}

// Build keeps links to the other filters on the same domain and range.
func (m *TrafficMap) build(s Scope, filter string) *mapView {
	if !slices.ContainsFunc(mapFilters, func(f struct{ Value, Name string }) bool { return f.Value == filter }) {
		filter = ""
	}
	v := &mapView{Filter: filter, GeoOff: !m.GeoOn, TwoHours: s.Range == "1h" || s.Range == "", MarksOff: true}
	for _, f := range mapFilters {
		link := s.Link("/traffic")
		if f.Value != "" {
			sep := "?"
			if strings.Contains(link, "?") {
				sep = "&"
			}
			link += sep + url.Values{"map": {f.Value}}.Encode()
		}
		v.Links = append(v.Links, mapLink{Name: f.Name, URL: link, On: f.Value == filter})
	}
	if v.GeoOff {
		return v
	}
	if m.Config != nil {
		if text, err := m.Config.Active(); err == nil {
			v.MarksOff = !haproxycfg.HasLayerMarks(text)
		}
	}

	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	// The top lists are kept per hour, so the totals start on the hour too.
	q := store.RollupQuery{From: now().Add(-s.Window).Truncate(time.Hour), Site: s.Site, Outcome: filter}
	counts, err := m.Rollup.Counts(q)
	if err != nil {
		v.Failed = true
		return v
	}
	countries, err := m.Rollup.Top("country", q, 1000)
	if err != nil {
		v.Failed = true
		return v
	}

	total, located, top := 0, 0, 0
	for _, c := range counts {
		total += c.N
	}
	byCode := map[string]int{}
	for _, c := range countries {
		if c.Value == "" {
			continue
		}
		byCode[c.Value] += c.N
		located += c.N
		top = max(top, byCode[c.Value])
	}
	v.Unlocated = max(0, total-located)
	v.Empty = located == 0

	names := map[string]string{"XK": "Kosovo"}
	for _, c := range isoCountries {
		names[c.Code] = c.Name
	}
	name := func(code string) string {
		if n := names[code]; n != "" {
			return n
		}
		return code
	}

	continentOf := map[string]string{}
	for _, shape := range m.World {
		continentOf[shape.Code] = shape.Continent
		n := byCode[shape.Code]
		v.Shapes = append(v.Shapes, mapShape{Code: shape.Code, Name: name(shape.Code), Path: shape.Path, N: n, Level: heatLevel(n, top)})
	}

	continents := map[string]int{}
	for code, n := range byCode {
		v.Rows = append(v.Rows, mapRow{Code: code, Name: name(code), N: n, Pct: percent(n, located)})
		continent := continentNames[continentOf[code]]
		if continent == "" {
			continent = "Lainnya"
		}
		continents[continent] += n
	}
	slices.SortFunc(v.Rows, func(a, b mapRow) int {
		if a.N != b.N {
			return b.N - a.N
		}
		return strings.Compare(a.Name, b.Name)
	})
	for continent, n := range continents {
		v.Continents = append(v.Continents, summaryRow{Value: continent, N: n, Pct: percent(n, located)})
	}
	slices.SortFunc(v.Continents, func(a, b summaryRow) int {
		if a.N != b.N {
			return b.N - a.N
		}
		return strings.Compare(a.Value, b.Value)
	})
	v.Legend = heatLegend(top)
	return v
}

// heatLevel colours n on a logarithmic scale against the busiest country:
// 0 for none, then 1 to 5.
func heatLevel(n, top int) int {
	switch {
	case n <= 0:
		return 0
	case top <= 1 || n >= top:
		return 5
	}
	return 1 + int(4*math.Log(float64(n))/math.Log(float64(top)))
}

// heatLegend is the smallest count of each level that occurs.
func heatLegend(top int) []mapLegend {
	var out []mapLegend
	for level := 1; level <= 5; level++ {
		from := max(1, int(math.Ceil(math.Pow(float64(top), float64(level-1)/4)-1e-9)))
		if top < 1 || from > top || heatLevel(from, top) != level {
			continue
		}
		out = append(out, mapLegend{Level: level, From: from})
	}
	return out
}
