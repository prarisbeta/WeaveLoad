package web

import (
	"net/http"
	"strings"

	"haproxy-gui/internal/haproxycfg"
)

// publicFrontends are the ones of BlocklistFrontends this config has.
func publicFrontends(content string) []string {
	have := haproxycfg.BlocklistEnforced(content, BlocklistFrontends)
	var out []string
	for _, f := range BlocklistFrontends {
		if _, ok := have[f]; ok {
			out = append(out, f)
		}
	}
	return out
}

// LayersEnable makes HAProxy log which GUI rule refused a request.
type LayersEnable struct{ *PoolService }

func (h *LayersEnable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	content, err := h.Config.Active()
	if err != nil {
		redirectPolicy(w, r, "Gagal: konfigurasi aktif tidak bisa dibaca: "+err.Error())
		return
	}
	names := publicFrontends(content)
	if len(names) == 0 {
		redirectPolicy(w, r, "Gagal: tidak ada frontend publik di konfigurasi.")
		return
	}
	updated, err := haproxycfg.EnsureLayerMarks(content, names)
	if err != nil {
		redirectPolicy(w, r, "Gagal: "+err.Error())
		return
	}
	if updated == content {
		redirectPolicy(w, r, "Pencatatan lapisan sudah aktif.")
		return
	}
	res, ok, fail := h.apply(r, "layers.enable", strings.Join(names, ","), "layer logging added to "+strings.Join(names, ", "), updated)
	layersNotice(w, r, res, ok, fail, "Pencatatan lapisan aktif.")
}

// LayersDisable removes the layer marks.
type LayersDisable struct{ *PoolService }

func (h *LayersDisable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	content, err := h.Config.Active()
	if err != nil {
		redirectPolicy(w, r, "Gagal: konfigurasi aktif tidak bisa dibaca: "+err.Error())
		return
	}
	if !haproxycfg.HasLayerMarks(content) {
		redirectPolicy(w, r, "Pencatatan lapisan sudah mati.")
		return
	}
	res, ok, fail := h.apply(r, "layers.disable", "frontend", "layer logging removed", haproxycfg.StripLayerMarks(content))
	layersNotice(w, r, res, ok, fail, "Pencatatan lapisan dicabut.")
}

func layersNotice(w http.ResponseWriter, r *http.Request, res poolResult, ok bool, fail *applyFailure, done string) {
	switch {
	case fail != nil:
		redirectPolicy(w, r, "Gagal: "+fail.msg)
	case !ok:
		redirectPolicy(w, r, "Gagal: "+res.Message+" Konfigurasi dikembalikan, tidak ada yang berubah.")
	default:
		redirectPolicy(w, r, done)
	}
}
