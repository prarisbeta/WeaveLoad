package web

import (
	"net/http"
	"sort"

	"haproxy-gui/internal/haproxylog"
)

type domainRow struct {
	Domain, HTTPPool, HTTPSPool string
	Up, Total                   int
	Missing                     bool   // a named pool is not in the config: visitors get 503
	Manage                      string // the pool whose page changes this domain
}

// DomainsHandler lists the routed domains; it only reads.
type DomainsHandler struct{ *PoolService }

func (h *DomainsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cfg, snap, statsErr, err := h.load()
	if err != nil {
		http.Error(w, "Konfigurasi tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}
	httpPath, httpsPath := h.mapPaths()
	rows := map[string]*domainRow{}
	mapErr := ""
	for _, m := range []struct {
		path  string
		https bool
	}{{httpPath, false}, {httpsPath, true}} {
		entries, err := readMapFile(m.path, true)
		if err != nil {
			mapErr = "File map tidak bisa dibaca: " + err.Error()
			continue
		}
		for _, e := range entries {
			d := haproxylog.NormalizeHost(e.Key)
			if d == "" {
				continue
			}
			if rows[d] == nil {
				rows[d] = &domainRow{Domain: d}
			}
			if m.https {
				rows[d].HTTPSPool = e.Value
			} else {
				rows[d].HTTPPool = e.Value
			}
		}
	}
	out := make([]domainRow, 0, len(rows))
	for _, row := range rows {
		pools := []string{row.HTTPSPool, row.HTTPPool}
		if pools[0] == pools[1] {
			pools = pools[:1]
		}
		for _, name := range pools {
			if name == "" {
				continue
			}
			p, ok := cfg.Pool(name)
			if !ok {
				row.Missing = true
				continue
			}
			if row.Manage == "" {
				row.Manage = name
			}
			v := joinPool(p, snap)
			row.Up += v.Up
			row.Total += len(v.Members)
		}
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	renderTemplate(w, h.Templates, "domains.html", struct {
		Chrome
		Rows             []domainRow
		StatsErr, MapErr string
	}{NewChrome(r, "domains"), out, statsErr, mapErr})
}
