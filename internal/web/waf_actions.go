package web

import (
	"net/http"
	"sort"
	"strings"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/waf"
)

// WAFController is what the actions need from waf.Control.
type WAFController interface {
	WriteSPOE() (waf.Result, error)
	SetEngine(waf.Engine) (waf.Result, error)
	Restart() (waf.Result, error)
}

// WAFActions are the buttons on the WAF page: connect, disconnect, switch
// between detecting and blocking, restart. Each one writes whatever files it
// needs, validates, applies with automatic rollback and restarts the agent
// itself, so nobody edits a file by hand. The HAProxy side reuses the pool
// pipeline (haproxy -c, backup, reload, rollback, audit).
type WAFActions struct {
	*PoolService
	Control  WAFController
	WAF      WAFSource // nil when the integration is off
	WAFConfig waf.Config
	Frontend string // the HTTPS frontend to inspect; "https_in" by default
}

func (a *WAFActions) frontend() string {
	if a.Frontend != "" {
		return a.Frontend
	}
	return "https_in"
}

// result renders the message fragment the page shows under the buttons.
func (a *WAFActions) result(w http.ResponseWriter, ok bool, msg, output string) {
	renderTemplate(w, a.Templates, "pool_result.html", poolResult{OK: ok, Message: msg, Output: output})
}

func (a *WAFActions) audit(r *http.Request, action, detail string) {
	u, _ := auth.UserFromContext(r.Context())
	_ = a.Audit.Record(store.AuditEntry{UserEmail: u.Email, RemoteIP: clientIP(r), Action: action, Detail: detail})
}

// helper runs one helper step and reports a failure to the user.
func (a *WAFActions) helper(w http.ResponseWriter, r *http.Request, action string, res waf.Result, err error) bool {
	if err != nil {
		a.audit(r, action, "helper could not run: "+err.Error())
		http.Error(w, "Pembantu WAF tidak bisa dijalankan: "+err.Error(), http.StatusInternalServerError)
		return false
	}
	if !res.OK {
		a.audit(r, action, "helper failed: "+strings.TrimSpace(res.Output))
		a.result(w, false, "Langkah gagal, tidak ada yang diubah.", res.Output)
		return false
	}
	return true
}

// applyHAProxy runs the shared pipeline and renders its failure, or returns ok.
func (a *WAFActions) applyHAProxy(w http.ResponseWriter, r *http.Request, action, line, updated string) bool {
	res, ok, fail := a.applyConfig(r, action, a.frontend(), line, updated)
	if fail != nil {
		http.Error(w, fail.msg, fail.code)
		return false
	}
	if !ok {
		renderTemplate(w, a.Templates, "pool_result.html", res)
		return false
	}
	return true
}

// WAFConnect connects the HTTPS frontend to the agent. It adds no deny rule,
// so nothing is blocked and a dead agent never takes a site down.
type WAFConnect struct{ *WAFActions }

func (h *WAFConnect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	content, err := h.PoolService.Config.Active()
	if err != nil {
		http.Error(w, "Konfigurasi aktif tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if haproxycfg.WAFConnected(content) {
		h.result(w, true, "Firewall web sudah tersambung.", "")
		return
	}
	updated, err := haproxycfg.SetWAF(content, h.frontend(), true, h.WAFConfig.FrontendLines(), h.WAFConfig.BackendBlock())
	if err != nil {
		h.result(w, false, "Tidak bisa menyambungkan: "+err.Error(), "")
		return
	}
	// The file HAProxy's filter reads must exist before the reload that names it.
	res, herr := h.Control.WriteSPOE()
	if !h.helper(w, r, "waf.connect", res, herr) {
		return
	}
	if !h.applyHAProxy(w, r, "waf.connect", "WAF connected to frontend "+h.frontend()+" (detection only)", updated) {
		return
	}
	w.Header().Set("HX-Refresh", "true")
	h.result(w, true, "Firewall web tersambung dalam mode hanya deteksi. Belum ada yang diblokir.", "")
}

// WAFDisconnect takes the WAF out of HAProxy; the agent keeps running idle.
type WAFDisconnect struct{ *WAFActions }

func (h *WAFDisconnect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	content, err := h.PoolService.Config.Active()
	if err != nil {
		http.Error(w, "Konfigurasi aktif tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !haproxycfg.WAFConnected(content) {
		h.result(w, true, "Firewall web memang belum tersambung.", "")
		return
	}
	updated, _ := haproxycfg.SetWAF(content, h.frontend(), false, "", "")
	if !h.applyHAProxy(w, r, "waf.disconnect", "WAF removed from frontend "+h.frontend(), updated) {
		return
	}
	// Back to detection so a later reconnect never starts out blocking.
	res, herr := h.Control.SetEngine(waf.EngineDetect)
	if herr == nil && !res.OK {
		h.audit(r, "waf.disconnect", "agent engine reset failed: "+strings.TrimSpace(res.Output))
	}
	w.Header().Set("HX-Refresh", "true")
	h.result(w, true, "Firewall web dilepas dari HAProxy. Pengunjung tidak lagi diperiksa.", "")
}

// WAFMode switches between detecting and blocking.
//
//	mode=detect
//	mode=block&scope=all | scope=selected&host=a.id&host=b.id [&force=1]
type WAFMode struct{ *WAFActions }

func (h *WAFMode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	content, err := h.PoolService.Config.Active()
	if err != nil {
		http.Error(w, "Konfigurasi aktif tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.PostFormValue("mode") {
	case "detect":
		h.detect(w, r, content)
	case "block":
		h.block(w, r, content)
	default:
		http.Error(w, "mode must be detect or block", http.StatusBadRequest)
	}
}

func (h *WAFMode) detect(w http.ResponseWriter, r *http.Request, content string) {
	// HAProxy first: with the deny line gone, the agent's decision is ignored
	// while it is restarted into detection.
	if haproxycfg.WAFBlocking(content) {
		updated, _ := haproxycfg.SetWAFBlock(content, false, nil)
		if !h.applyHAProxy(w, r, "waf.mode.detect", "WAF deny line removed", updated) {
			return
		}
	}
	res, herr := h.Control.SetEngine(waf.EngineDetect)
	if !h.helper(w, r, "waf.mode.detect", res, herr) {
		return
	}
	h.audit(r, "waf.mode.detect", "detection only")
	w.Header().Set("HX-Refresh", "true")
	h.result(w, true, "Kembali ke mode hanya deteksi: serangan dicatat, tidak ada yang diblokir.", "")
}

func (h *WAFMode) block(w http.ResponseWriter, r *http.Request, content string) {
	if !haproxycfg.WAFConnected(content) {
		h.result(w, false, "Sambungkan firewall web dulu sebelum memblokir.", "")
		return
	}
	var hosts []string
	if r.PostFormValue("scope") == "selected" {
		hosts = cleanHosts(r.PostForm["host"])
		if len(hosts) == 0 {
			h.result(w, false, "Pilih minimal satu domain, atau pilih semua domain.", "")
			return
		}
	}
	// Blocking on a path nobody saw work only hides the problem.
	if r.PostFormValue("force") != "1" && h.WAF != nil {
		if st := h.WAF.Status(r.Context()); !st.Reachable || st.Requests < 1 {
			h.result(w, false, "Agen belum memeriksa satu pun request, jadi jalurnya belum terbukti. Buka salah satu situs dulu, atau centang \"tetap blokir\".", "")
			return
		}
	}
	updated, err := haproxycfg.SetWAFBlock(content, true, hosts)
	if err != nil {
		h.result(w, false, "Tidak bisa memblokir: "+err.Error(), "")
		return
	}
	// The agent decides first, then HAProxy acts. If the second step fails the
	// agent goes back to detection so the two halves never disagree.
	res, herr := h.Control.SetEngine(waf.EngineBlock)
	if !h.helper(w, r, "waf.mode.block", res, herr) {
		return
	}
	scope := "all sites"
	if len(hosts) > 0 {
		scope = strings.Join(hosts, ", ")
	}
	if !h.applyHAProxy(w, r, "waf.mode.block", "WAF blocking on for "+scope, updated) {
		if back, e := h.Control.SetEngine(waf.EngineDetect); e != nil || !back.OK {
			h.audit(r, "waf.mode.block", "could not put the agent back in detection")
		}
		return
	}
	w.Header().Set("HX-Refresh", "true")
	if len(hosts) == 0 {
		h.result(w, true, "Pemblokiran aktif untuk semua domain. IP di daftar putih tidak pernah diblokir.", "")
		return
	}
	h.result(w, true, "Pemblokiran aktif untuk: "+strings.Join(hosts, ", ")+".", "")
}

// WAFRestart restarts the agent alone. The Restart button of the gateway
// restarts it together with HAProxy.
type WAFRestart struct{ *WAFActions }

func (h *WAFRestart) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	res, err := h.Control.Restart()
	if !h.helper(w, r, "waf.restart", res, err) {
		return
	}
	h.audit(r, "waf.restart", "agent restarted")
	h.result(w, true, "Agen firewall web dijalankan ulang.", "")
}

func cleanHosts(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range in {
		h = normaliseHost(h)
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// WAFSites lists the domains served over HTTPS, for choosing where to block.
func (s *PoolService) WAFSites() []string {
	_, httpsPath := s.mapPaths()
	entries, err := readMapFile(httpsPath, true)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Key)
	}
	sort.Strings(out)
	return out
}
