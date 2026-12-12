package web

import (
	"net/http"
	"strings"

	"haproxy-gui/internal/haproxycfg"
)

// TrapsEnforce handles POST /api/traps/enable: it adds the trap-path block
// and the AI crawler policy (default: limit to 30 requests per minute per
// IP) to every public frontend, through the shared validate, backup, reload
// and rollback pipeline.
type TrapsEnforce struct{ *PoolService }

func (h *TrapsEnforce) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	content, err := h.Config.Active()
	if err != nil {
		redirectPolicy(w, r, "Gagal: konfigurasi aktif tidak bisa dibaca: "+err.Error())
		return
	}
	updated, changed, err := haproxycfg.SetTraps(content, BlocklistFrontends, true, haproxycfg.DefaultTrapConfig())
	if err != nil {
		redirectPolicy(w, r, "Gagal: "+err.Error())
		return
	}
	if len(changed) == 0 {
		redirectPolicy(w, r, "Tidak ada yang diubah: jebakan URL sudah aktif.")
		return
	}
	res, ok, fail := h.applyConfig(r, "traps.enable", strings.Join(changed, ","), "trap paths and AI crawler limit added to "+strings.Join(changed, ", "), updated)
	if fail != nil {
		redirectPolicy(w, r, "Gagal: "+fail.msg)
		return
	}
	if !ok {
		redirectPolicy(w, r, "Gagal: "+res.Message+" Konfigurasi dikembalikan, tidak ada yang berubah.")
		return
	}
	redirectPolicy(w, r, "Jebakan URL aktif di: "+strings.Join(changed, ", ")+". Crawler AI dibatasi 30 permintaan per menit per IP.")
}

// trapGaps returns the public frontends that exist but do not carry the trap
// URLs and crawler limit. Empty when the config cannot be read.
func trapGaps(cfg ConfigStore) []string {
	if cfg == nil {
		return nil
	}
	content, err := cfg.Active()
	if err != nil {
		return nil
	}
	state := haproxycfg.TrapsEnabled(content, BlocklistFrontends)
	var gaps []string
	for _, f := range BlocklistFrontends {
		if on, exists := state[f]; exists && !on {
			gaps = append(gaps, f)
		}
	}
	return gaps
}
