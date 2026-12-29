package web

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/timemachine"
)

// liveRows is the most rows one answer carries.
const liveRows = 50

// TrafficLive serves GET /api/traffic/live, which /traffic polls: the requests
// logged since the offset the caller already has.
type TrafficLive struct {
	LogPath string
	Geo     interface{ Lookup(string) geoip.Info } // nil leaves countries empty
}

type liveRow struct {
	Waktu  string `json:"waktu"`
	IP     string `json:"ip"`
	Negara string `json:"negara"`
	Domain string `json:"domain"`
	Path   string `json:"path"`
	Method string `json:"method"`
	Status int    `json:"status"`
	Tanda  string `json:"tanda"` // "ditolak", "dicatat" or ""
	// Jaringan is the source network, "AS13335 Cloudflare".
	Jaringan string `json:"jaringan"`
}

func (h *TrafficLive) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	after, err := strconv.ParseInt(q.Get("after"), 10, 64)
	if err != nil || after < 0 {
		after = -1
	}
	lines, next, skipped, err := haproxylog.Follow(h.LogPath, after)
	if err != nil {
		http.Error(w, "log tidak bisa dibaca", http.StatusServiceUnavailable)
		return
	}
	// Public traffic only, as in the totals: the page's own polling comes in
	// through the GUI frontend and would count and light up itself.
	lines = slices.DeleteFunc(lines, func(l haproxylog.Line) bool {
		return !slices.Contains(BlocklistFrontends, strings.TrimSuffix(l.Frontend, "~"))
	})
	if site := haproxylog.NormalizeHost(q.Get("site")); site != "" {
		lines = slices.DeleteFunc(lines, func(l haproxylog.Line) bool { return haproxylog.NormalizeHost(l.Host) != site })
	}
	out := struct {
		Posisi   int64          `json:"posisi"`
		Baru     int            `json:"baru"`
		Terlewat bool           `json:"terlewat"`
		Negara   map[string]int `json:"negara"`
		Baris    *[]liveRow     `json:"baris,omitempty"` // nil without view_security
		// The newest marked rows, so busy traffic cannot push them out.
		Serangan *[]liveRow `json:"serangan,omitempty"`
	}{Posisi: next, Terlewat: skipped, Negara: map[string]int{}}
	if after >= 0 {
		out.Baru = len(lines)
		for _, l := range lines {
			if c := h.lookup(clientAddr(l)).Country; c != "" {
				out.Negara[c]++
			}
		}
	}
	u, _ := auth.UserFromContext(r.Context())
	if u.Role.Can(store.CapViewSecurity) {
		rows, attacks := []liveRow{}, []liveRow{}
		layer := q.Get("layer") // narrows the marked rows only
		for i := len(lines) - 1; i >= 0 && (len(rows) < liveRows || len(attacks) < liveRows); i-- {
			l, mark := lines[i], liveMark(lines[i])
			if layer != "" && strings.TrimSuffix(l.Layer, "log") != strings.TrimSuffix(layer, "log") {
				mark = ""
			}
			all, marked := len(rows) < liveRows, mark != "" && len(attacks) < liveRows
			if !all && !marked {
				continue
			}
			ip := clientAddr(l)
			info := h.lookup(ip)
			row := liveRow{
				Waktu: l.Time.Format("15:04:05"), IP: ip, Negara: info.Country, Jaringan: network(info),
				Domain: haproxylog.NormalizeHost(l.Host), Path: l.Path, Method: l.Method,
				Status: l.StatusCode, Tanda: mark,
			}
			if all {
				rows = append(rows, row)
			}
			if marked {
				attacks = append(attacks, row)
			}
		}
		out.Baris, out.Serangan = &rows, &attacks
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out) // the client went away; nothing to do
}

func (h *TrafficLive) lookup(ip string) geoip.Info {
	if h.Geo == nil {
		return geoip.Info{}
	}
	return h.Geo.Lookup(ip)
}

func network(i geoip.Info) string {
	if i.ASN == 0 {
		return i.ASOrg
	}
	return strings.TrimSpace("AS" + strconv.FormatUint(uint64(i.ASN), 10) + " " + i.ASOrg)
}

// clientAddr is the visitor behind Cloudflare, else the connection's address.
func clientAddr(l haproxylog.Line) string {
	if req, ok := timemachine.FromLine(l); ok {
		return req.IP.String()
	}
	return l.ClientIP
}

// liveMark says what the protection layers did with a request. A 403 or 429
// that reached no server was refused by a rule without a layer mark.
func liveMark(l haproxylog.Line) string {
	switch {
	case strings.HasSuffix(l.Layer, "log"):
		return "dicatat"
	case l.Layer != "" || l.Server == "<NOSRV>" && (l.StatusCode == 403 || l.StatusCode == 429):
		return "ditolak"
	}
	return ""
}
