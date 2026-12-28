package web

import (
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/store"
)

// PolicyEngine is the slice of *policy.Engine the web layer drives.
type PolicyEngine interface {
	Config() policy.Config
	SaveConfig(c policy.Config, actor string) error
	Check(policy.Action) policy.Decision
	Submit(policy.Action) (store.PolicyAction, policy.Decision, error)
	Approve(id int64, actor string) (store.PolicyAction, error)
	Reject(id int64, actor string) error
	Revert(id int64, actor string) error
}

// PolicyStore lists recorded policy actions.
type PolicyStore interface {
	ListPolicyActions(status string, limit int) ([]store.PolicyAction, error)
}

// PolicyHandler renders GET /policy: the kill switch, per-action modes,
// pending approvals and recent history.
type PolicyHandler struct {
	Engine    PolicyEngine
	Store     PolicyStore
	Templates *template.Template
	Edition   string // one-line licence summary shown on the page
}

func (h *PolicyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	pending, err := h.Store.ListPolicyActions("pending", 100)
	if err != nil {
		http.Error(w, "failed to load policy actions: "+err.Error(), http.StatusInternalServerError)
		return
	}
	all, err := h.Store.ListPolicyActions("", 200)
	if err != nil {
		http.Error(w, "failed to load policy actions: "+err.Error(), http.StatusInternalServerError)
		return
	}
	history := historyOnly(all, 50)
	u, _ := auth.UserFromContext(r.Context())
	cfg := h.Engine.Config()
	renderTemplate(w, h.Templates, "policy.html", struct {
		Chrome
		Config       policy.Config
		Types        []policy.ActionType
		Pending      []store.PolicyAction
		History      []store.PolicyAction
		CanDecide    bool
		CanConfigure bool
		DefaultMin   int
		AutoRules    []autoRuleView
		AutoTTLMin   int
		MaxMin       int
		Protected    string
		Notice       string
		Edition      string
		Summary      policySummary
	}{
		Chrome: NewChrome(r, "policy"), Config: cfg, Types: policy.Types,
		Pending: pending, History: history,
		CanDecide:    u.Role.Can(store.CapRuntimeControl),
		CanConfigure: u.Role.Can(store.CapManageSettings),
		AutoRules:    autoRuleViews(cfg),
		AutoTTLMin:   autoTTLMinutes(cfg),
		DefaultMin:   int(cfg.DefaultTTL / time.Minute), MaxMin: int(cfg.MaxTTL / time.Minute),
		Protected: strings.Join(cfg.ProtectedCIDRs, "\n"),
		Notice:    takeFlash(w, r),
		Edition:   h.Edition,
		Summary:   policySummaryOf(cfg, policy.Types),
	})
}

// policyModeRow is one action type with its current mode, for the summary.
type policyModeRow struct {
	Type   policy.ActionType
	Mode   policy.Mode
	Max    int
	Active bool // mode is anything but off
}

// policySummary counts the action types the engine will act on.
type policySummary struct {
	Total, Active, Off int
	Rows               []policyModeRow
}

// policySummaryOf lists each action type with its mode and hourly cap. A type
// with no configured mode counts as off, matching the engine's own default.
func policySummaryOf(c policy.Config, types []policy.ActionType) policySummary {
	s := policySummary{Total: len(types), Rows: make([]policyModeRow, 0, len(types))}
	for _, t := range types {
		m, ok := c.Modes[t]
		if !ok || m == "" {
			m = policy.ModeOff
		}
		row := policyModeRow{Type: t, Mode: m, Max: c.MaxPerHour[t], Active: m != policy.ModeOff}
		if row.Active {
			s.Active++
		} else {
			s.Off++
		}
		s.Rows = append(s.Rows, row)
	}
	return s
}

// historyOnly keeps decided actions (anything but "pending", which belongs to
// the Pusat Keamanan queue) and returns at most limit of them.
func historyOnly(all []store.PolicyAction, limit int) []store.PolicyAction {
	var out []store.PolicyAction
	for _, a := range all {
		if a.Status == "pending" {
			continue
		}
		out = append(out, a)
		if len(out) == limit {
			break
		}
	}
	return out
}

// PolicyDecisionAction handles POST /api/policy/{id}/{approve|reject|revert}.
type PolicyDecisionAction struct {
	Engine PolicyEngine
	Verb   string // approve | reject | revert
}

func (h *PolicyDecisionAction) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid action id", http.StatusBadRequest)
		return
	}
	u, _ := auth.UserFromContext(r.Context())
	notice := ""
	switch h.Verb {
	case "approve":
		var rec store.PolicyAction
		rec, err = h.Engine.Approve(id, u.Email)
		if err == nil && rec.Status == "failed" {
			err = fmt.Errorf("execution failed: %s", rec.Result)
		}
		notice = "Aksi dijalankan."
	case "reject":
		err = h.Engine.Reject(id, u.Email)
		notice = "Aksi ditolak."
	case "revert":
		err = h.Engine.Revert(id, u.Email)
		notice = "Aksi dibatalkan."
	default:
		http.Error(w, "unknown verb", http.StatusBadRequest)
		return
	}
	if err != nil {
		notice = "Gagal: " + err.Error()
		if err.Error() == "kill switch is on" {
			notice = "Gagal: kill switch sedang aktif, jadi tidak ada aksi yang dijalankan. Matikan kill switch di halaman Policy bila aksi ini memang perlu dijalankan."
		}
	}
	redirectPolicy(w, r, notice)
}

// PolicyProposeAction handles POST /api/policy/propose: a person asks the
// engine to block one IP from a page that shows it (the IP risk profile). The
// request is capped at "propose", so it only ever lands in the Pusat Keamanan
// queue, never runs by itself.
type PolicyProposeAction struct{ Engine PolicyEngine }

func (h *PolicyProposeAction) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	ip := strings.TrimSpace(r.PostFormValue("ip"))
	if _, err := netip.ParseAddr(ip); err != nil {
		http.Error(w, "invalid ip", http.StatusBadRequest)
		return
	}
	u, _ := auth.UserFromContext(r.Context())
	_, d, err := h.Engine.Submit(policy.Action{
		Type: policy.BlockIP, Target: ip, Reason: "diusulkan manual dari profil risiko",
		Source: "ui:" + u.Email, MaxMode: policy.ModePropose,
	})
	notice := "Usulan blokir " + ip + " dibuat. Putuskan di Pusat Keamanan."
	switch {
	case err != nil:
		notice = "Gagal: " + err.Error()
	case !d.Allowed:
		notice = "Gagal: " + strings.Join(d.Reasons, "; ")
	}
	redirectPolicy(w, r, notice)
}

// PolicyBulkAction handles POST /api/policy/bulk: approve or reject every
// proposal ticked in the Pusat Keamanan (verb=approve|reject, id repeated).
// Each id goes through the same Engine call as a single decision, so the
// kill switch, caps and protected ranges apply to every one.
type PolicyBulkAction struct{ Engine PolicyEngine }

func (h *PolicyBulkAction) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	verb := r.PostFormValue("verb")
	if verb != "approve" && verb != "reject" {
		http.Error(w, "verb must be approve or reject", http.StatusBadRequest)
		return
	}
	var ids []int64
	for _, raw := range r.PostForm["id"] {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			http.Error(w, "invalid action id", http.StatusBadRequest)
			return
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		redirectPolicy(w, r, "Gagal: belum ada usulan yang dipilih.")
		return
	}
	u, _ := auth.UserFromContext(r.Context())
	done, failedN := 0, 0
	firstErr := ""
	for _, id := range ids {
		var err error
		if verb == "approve" {
			var rec store.PolicyAction
			rec, err = h.Engine.Approve(id, u.Email)
			if err == nil && rec.Status == "failed" {
				err = fmt.Errorf("%s", rec.Result)
			}
		} else {
			err = h.Engine.Reject(id, u.Email)
		}
		if err != nil {
			failedN++
			if firstErr == "" {
				firstErr = err.Error()
			}
			continue
		}
		done++
	}
	redirectPolicy(w, r, bulkSummary(verb, done, failedN, firstErr))
}

// bulkSummary words the result of a bulk decision. It starts with "Gagal"
// only when nothing succeeded, so the page shows it as an error.
func bulkSummary(verb string, done, failedN int, firstErr string) string {
	word := "disetujui"
	if verb == "reject" {
		word = "ditolak"
	}
	if firstErr == "kill switch is on" {
		firstErr = "kill switch sedang aktif"
	}
	switch {
	case failedN == 0:
		return fmt.Sprintf("%d usulan %s.", done, word)
	case done == 0:
		return fmt.Sprintf("Gagal: tidak ada usulan yang %s (%s).", word, firstErr)
	}
	return fmt.Sprintf("%d usulan %s, %d gagal (%s).", done, word, failedN, firstErr)
}

// PolicyKillSwitchAction handles POST /api/policy/kill-switch (on=1|0).
type PolicyKillSwitchAction struct{ Engine PolicyEngine }

func (h *PolicyKillSwitchAction) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	u, _ := auth.UserFromContext(r.Context())
	c := h.Engine.Config()
	c.KillSwitch = r.FormValue("on") == "1"
	notice := "Kill switch dimatikan: Policy Engine aktif kembali."
	if c.KillSwitch {
		notice = "Kill switch AKTIF: semua aksi otomatis ditolak."
	}
	if err := h.Engine.SaveConfig(c, u.Email); err != nil {
		notice = "Gagal: " + err.Error()
	}
	redirectPolicy(w, r, notice)
}

// PolicyConfigAction handles POST /api/policy/config.
type PolicyConfigAction struct{ Engine PolicyEngine }

func (h *PolicyConfigAction) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	u, _ := auth.UserFromContext(r.Context())
	c := h.Engine.Config()

	for _, t := range policy.Types {
		if v := r.FormValue("mode_" + string(t)); v != "" {
			c.Modes[t] = policy.Mode(v)
		}
		if v := r.FormValue("max_" + string(t)); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				redirectPolicy(w, r, "Gagal: batas per jam harus angka >= 0")
				return
			}
			c.MaxPerHour[t] = n
		}
	}
	if v := r.FormValue("default_ttl_min"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			redirectPolicy(w, r, "Gagal: TTL bawaan harus angka > 0 (menit)")
			return
		}
		c.DefaultTTL = time.Duration(n) * time.Minute
	}
	if v := r.FormValue("max_ttl_min"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			redirectPolicy(w, r, "Gagal: TTL maksimum harus angka > 0 (menit)")
			return
		}
		c.MaxTTL = time.Duration(n) * time.Minute
	}
	if v := r.FormValue("canary_min"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 60 {
			redirectPolicy(w, r, "Gagal: menit canary harus 0-60 (0 = mati)")
			return
		}
		c.CanaryMinutes = n
	}
	if r.FormValue("auto_present") == "1" {
		c.AutoRules = nil
		for _, name := range policy.AutoEligible {
			if r.FormValue("auto_"+name) == "1" {
				c.AutoRules = append(c.AutoRules, name)
			}
		}
		if v := r.FormValue("auto_ttl_min"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 15 || n > 60 {
				redirectPolicy(w, r, "Gagal: lama blokir otomatis harus 15-60 menit")
				return
			}
			c.AutoTTL = time.Duration(n) * time.Minute
		}
	}
	c.ProtectedCIDRs = nil
	for _, line := range strings.FieldsFunc(r.FormValue("protected_cidrs"), func(r rune) bool { return r == '\n' || r == ',' || r == ' ' || r == '\r' }) {
		c.ProtectedCIDRs = append(c.ProtectedCIDRs, line)
	}

	notice := "Konfigurasi policy disimpan."
	if err := h.Engine.SaveConfig(c, u.Email); err != nil {
		notice = "Gagal: " + err.Error()
	}
	redirectPolicy(w, r, notice)
}

func redirectPolicy(w http.ResponseWriter, r *http.Request, notice string) {
	http.SetCookie(w, &http.Cookie{
		Name: "policy_notice", Value: url.QueryEscape(notice), Path: "/",
		MaxAge: 60, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, policyReturnTarget(r.FormValue("return")), http.StatusSeeOther)
}

// policyReturnTarget is where to send the user after a policy action: the
// Pusat Keamanan page they came from when the form says so, otherwise /policy.
// Only /secops paths and the blocked page on this site are accepted, so the form
// field cannot be used as an open redirect.
func policyReturnTarget(ret string) string {
	if ret == "/security/blocked" || ret == "/security/geo" || ret == "/security/bots" || ret == "/security/challenge" || ret == "/security?tab=manual" || ret == "/" {
		return ret
	}
	if ret == "/secops" || strings.HasPrefix(ret, "/secops?") {
		if !strings.ContainsAny(ret, "\\\r\n") {
			return ret
		}
	}
	return "/policy"
}

// takeFlash returns the one-shot message set by the last action and clears
// it. It travels in a cookie the server set, not in the URL, so a crafted link
// cannot put text of its choosing on the page.
func takeFlash(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie("policy_notice")
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: "policy_notice", Path: "/", MaxAge: -1})
	v, err := url.QueryUnescape(c.Value)
	if err != nil {
		return ""
	}
	return v
}

type autoRuleView struct {
	Name string
	On   bool
}

func autoRuleViews(c policy.Config) []autoRuleView {
	out := make([]autoRuleView, 0, len(policy.AutoEligible))
	for _, n := range policy.AutoEligible {
		on := false
		for _, r := range c.AutoRules {
			if r == n {
				on = true
			}
		}
		out = append(out, autoRuleView{Name: n, On: on})
	}
	return out
}

func autoTTLMinutes(c policy.Config) int {
	if c.AutoTTL <= 0 {
		return int(policy.DefaultAutoTTL / time.Minute)
	}
	return int(c.AutoTTL / time.Minute)
}
