package web

import (
	"net/http"
	"strings"

	"haproxy-gui/internal/haproxycfg"
)

// BlocklistFrontends are the public HTTP frontends that must refuse blocked IPs.
// The GUI's own frontend (https_gui_in) is already limited to admin IPs.
var BlocklistFrontends = []string{"http_in", "https_in"}

// BlocklistEnforce handles POST /api/blocklist/enforce: it writes the deny
// rule for blocklist_ip.lst into every public frontend that lacks it, through
// the shared validate, backup, reload and rollback pipeline. Without this rule
// an IP on the blocklist is still served by backends that do not carry one.
type BlocklistEnforce struct{ *PoolService }

func (h *BlocklistEnforce) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	content, err := h.Config.Active()
	if err != nil {
		redirectPolicy(w, r, "Gagal: konfigurasi aktif tidak bisa dibaca: "+err.Error())
		return
	}
	updated, changed, err := haproxycfg.EnsureBlocklistDeny(content, BlocklistFrontends)
	if err != nil {
		redirectPolicy(w, r, "Gagal: "+err.Error())
		return
	}
	if len(changed) == 0 {
		redirectPolicy(w, r, "Penegakan blokir sudah aktif di semua frontend publik.")
		return
	}
	res, ok, fail := h.applyConfig(r, "blocklist.enforce", strings.Join(changed, ","), "blocklist deny rule added to "+strings.Join(changed, ", "), updated)
	if fail != nil {
		redirectPolicy(w, r, "Gagal: "+fail.msg)
		return
	}
	if !ok {
		redirectPolicy(w, r, "Gagal: "+res.Message+" Konfigurasi dikembalikan, tidak ada yang berubah.")
		return
	}
	redirectPolicy(w, r, "Penegakan blokir aktif di: "+strings.Join(changed, ", ")+". IP di daftar blokir kini langsung dijawab 403.")
}

// wafState says what the WAF really does at HAProxy: "" when the config
// cannot be read, "off" when it is not connected (nothing is inspected),
// "detect" when it only logs, "block" when HAProxy refuses what it flags.
func wafState(cfg ConfigStore) string {
	if cfg == nil {
		return ""
	}
	content, err := cfg.Active()
	if err != nil {
		return ""
	}
	switch {
	case !haproxycfg.WAFConnected(content):
		return "off"
	case haproxycfg.WAFBlocking(content):
		return "block"
	}
	return "detect"
}

// blocklistGaps returns the frontends that exist but do not carry the
// blocklist rule. Empty when the config cannot be read, so the page shows no
// warning it cannot back up.
func blocklistGaps(cfg ConfigStore) []string {
	if cfg == nil {
		return nil
	}
	content, err := cfg.Active()
	if err != nil {
		return nil
	}
	state := haproxycfg.BlocklistEnforced(content, BlocklistFrontends)
	var gaps []string
	for _, f := range BlocklistFrontends {
		if on, exists := state[f]; exists && !on {
			gaps = append(gaps, f)
		}
	}
	return gaps
}
