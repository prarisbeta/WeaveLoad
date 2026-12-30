package web

import (
	"net/url"
	"time"

	"haproxy-gui/internal/store"
)

type attackLink struct {
	Title, Link string
	Current     bool
}

// attackURL is the list with q, one key replaced or (value "") removed.
func attackURL(q url.Values, key, value string) string {
	out := url.Values{}
	for k, v := range q {
		if k != key && k != "tab" && len(v) > 0 && v[0] != "" {
			out.Set(k, v[0])
		}
	}
	if value != "" {
		out.Set(key, value)
	}
	if len(out) == 0 {
		return "/security"
	}
	return "/security?" + out.Encode()
}

// attackChips names each filter in force, with the address that drops it.
func attackChips(q url.Values, f attackFilter) []attackLink {
	outcome := map[string]string{"denied": "Ditolak", "logged": "Dicatat"}[f.Outcome]
	layer := layerName(f.Layer)
	var out []attackLink
	for _, c := range []struct{ key, label, value string }{
		{"layer", "Lapisan", layer}, {"outcome", "Hasil", outcome}, {"ip", "IP", f.IP},
		{"path", "Path", f.Path}, {"country", "Negara", f.Country}, {"network", "Jaringan", f.Network},
	} {
		if c.value != "" {
			out = append(out, attackLink{Title: c.label + ": " + c.value, Link: attackURL(q, c.key, "")})
		}
	}
	return out
}

func attackPresetLinks(q url.Values, current string) []attackLink {
	titles := []string{"Semua", "Deteksi serangan", "Halaman masuk", "IP berskor tinggi", "Hanya dicatat"}
	out := make([]attackLink, len(attackPresets))
	for i, p := range attackPresets {
		out[i] = attackLink{Title: titles[i], Link: attackURL(q, "preset", p), Current: p == current}
	}
	return out
}

type attackBar struct {
	X, SeenY, SeenH, DeniedY, DeniedH, LoggedY, LoggedH int
	Title                                               string
}

type attackChart struct {
	Bars           []attackBar
	Width          int
	Top, Mid       int    // y axis
	From, Half, To string // x axis
}

// newAttackChart stacks refused under flagged counts over every request
// checked, on one scale 100 units high.
func newAttackChart(events []store.RollupEvent, counts []store.RollupCount, now time.Time, window time.Duration) attackChart {
	n, step, format := 12, 5*time.Minute, "15:04"
	switch {
	case window > 24*time.Hour:
		n, step, format = 56, 3*time.Hour, "02 Jan"
	case window > time.Hour:
		n, step, format = 48, 30*time.Minute, "02 Jan 15:04"
	}
	from := now.Add(-window)
	slot := func(t time.Time) int { return min(max(int(t.Sub(from)/step), 0), n-1) }
	seen, denied, logged := make([]int, n), make([]int, n), make([]int, n)
	for _, c := range counts {
		seen[slot(c.Bucket)] += c.N
	}
	for _, e := range events {
		if e.Outcome == "logged" {
			logged[slot(e.Bucket)] += e.N
		} else {
			denied[slot(e.Bucket)] += e.N
		}
	}
	top := 1
	for i := range seen {
		top = max(top, seen[i], denied[i]+logged[i])
	}
	bars := make([]attackBar, n)
	for i := range bars {
		s, d, l := seen[i]*100/top, denied[i]*100/top, logged[i]*100/top
		if denied[i] > 0 {
			d = max(d, 2) // a few refusals must not vanish beside thousands
		}
		l = min(l, 100-d)
		bars[i] = attackBar{
			X: i * 10, SeenY: 100 - s, SeenH: s, DeniedY: 100 - d, DeniedH: d, LoggedY: 100 - d - l, LoggedH: l,
			Title: from.Add(time.Duration(i)*step).Format("02 Jan 15:04") + ": " + formatNum(seen[i]) + " diperiksa, " +
				formatNum(denied[i]) + " ditolak, " + formatNum(logged[i]) + " dicatat",
		}
	}
	return attackChart{
		Bars: bars, Width: 10 * n, Top: top, Mid: top / 2,
		From: from.Format(format), Half: from.Add(window / 2).Format(format), To: now.Format(format),
	}
}
