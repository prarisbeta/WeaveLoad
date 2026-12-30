package web

import (
	"net/url"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

func TestAttackChips(t *testing.T) {
	q := url.Values{"site": {"a.id"}, "country": {"cn"}, "outcome": {"denied"}}
	got := attackChips(q, attackFilter{Country: "CN", Outcome: "denied"})
	if len(got) != 2 || got[0].Title != "Hasil: Ditolak" || got[0].Link != "/security?country=cn&site=a.id" ||
		got[1].Title != "Negara: CN" || got[1].Link != "/security?outcome=denied&site=a.id" {
		t.Fatalf("%+v", got)
	}
}

func TestAttackPresetLinks(t *testing.T) {
	got := attackPresetLinks(url.Values{"preset": {"waf"}, "site": {"a.id"}}, "waf")
	if len(got) != 5 || got[0].Link != "/security?site=a.id" || got[0].Current ||
		got[1].Link != "/security?preset=waf&site=a.id" || !got[1].Current {
		t.Fatalf("%+v", got)
	}
}

func TestAttackChartHasSeenSeriesAndAxes(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.Local)
	at := now.Add(-time.Minute)
	c := newAttackChart(
		[]store.RollupEvent{{Bucket: at, Outcome: "denied", N: 5}},
		[]store.RollupCount{{Bucket: at, Outcome: "passed", N: 15}, {Bucket: at, Outcome: "denied", N: 5}},
		now, time.Hour)
	last := c.Bars[11]
	if c.Top != 20 || c.Mid != 10 || last.SeenH != 100 || last.DeniedH != 25 || c.From != "11:00" || c.Half != "11:30" || c.To != "12:00" {
		t.Fatalf("top %d mid %d %+v %s %s %s", c.Top, c.Mid, last, c.From, c.Half, c.To)
	}
}

// A handful of refusals beside thousands of requests must still be visible.
func TestAttackChartKeepsSmallBarsVisible(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.Local)
	at := now.Add(-time.Minute)
	c := newAttackChart(
		[]store.RollupEvent{{Bucket: at, Outcome: "denied", N: 1}, {Bucket: at, Outcome: "logged", N: 999}},
		[]store.RollupCount{{Bucket: at, Outcome: "passed", N: 1000}}, now, time.Hour)
	if b := c.Bars[11]; b.DeniedH != 2 || b.LoggedH != 98 || b.LoggedY != 0 || c.Bars[0].DeniedH != 0 {
		t.Fatalf("%+v %+v", b, c.Bars[0])
	}
}
