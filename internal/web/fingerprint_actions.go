package web

import (
	"net/http"
	"strings"

	"haproxy-gui/internal/haproxycfg"
)

// FingerprintEnforce handles POST /api/fingerprint/enable: it adds the capture
// block (User-Agent, Accept-Language, header-order hash) to every public
// frontend that has the Host capture, through the shared validate, backup,
// reload and rollback pipeline. Without it the access log carries no client
// fingerprint and attackers who change IP cannot be grouped.
type FingerprintEnforce struct{ *PoolService }

func (h *FingerprintEnforce) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	content, err := h.Config.Active()
	if err != nil {
		redirectPolicy(w, r, "Gagal: konfigurasi aktif tidak bisa dibaca: "+err.Error())
		return
	}
	updated, changed, err := haproxycfg.SetFingerprint(content, BlocklistFrontends, true)
	if err != nil {
		redirectPolicy(w, r, "Gagal: "+err.Error())
		return
	}
	if len(changed) == 0 {
		redirectPolicy(w, r, "Tidak ada yang diubah: sidik jari klien sudah aktif, atau frontend belum menangkap header Host.")
		return
	}
	res, ok, fail := h.applyConfig(r, "fingerprint.enable", strings.Join(changed, ","), "client fingerprint capture added to "+strings.Join(changed, ", "), updated)
	if fail != nil {
		redirectPolicy(w, r, "Gagal: "+fail.msg)
		return
	}
	if !ok {
		redirectPolicy(w, r, "Gagal: "+res.Message+" Konfigurasi dikembalikan, tidak ada yang berubah.")
		return
	}
	redirectPolicy(w, r, "Sidik jari klien aktif di: "+strings.Join(changed, ", ")+". Log baru memuat User-Agent, bahasa, dan urutan header.")
}

// fingerprintGaps returns the public frontends that exist but do not capture
// the client fingerprint. Empty when the config cannot be read.
func fingerprintGaps(cfg ConfigStore) []string {
	if cfg == nil {
		return nil
	}
	content, err := cfg.Active()
	if err != nil {
		return nil
	}
	state := haproxycfg.FingerprintEnabled(content, BlocklistFrontends)
	var gaps []string
	for _, f := range BlocklistFrontends {
		if on, exists := state[f]; exists && !on {
			gaps = append(gaps, f)
		}
	}
	return gaps
}
