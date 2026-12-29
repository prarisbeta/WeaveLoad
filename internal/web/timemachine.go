package web

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/security"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/timemachine"
)

const (
	maxSimulatedRPS  = 1_000_000
	maxSimulatedList = 1000
)

// TimeMachine serves /security/simulate: a rule tried on old log lines. It only
// reads the config, never writes it.
type TimeMachine struct {
	Runner  *timemachine.Runner
	Service *PoolService
	Audit   interface {
		ListAudit(store.AuditFilter) ([]store.AuditEntry, error)
	}
	Templates *template.Template
}

// tmThresholds are the detector counts the form offers.
var tmThresholds = []struct {
	Name, Label string
	of          func(*security.Thresholds) *int
}{
	{"BruteForceThreshold", "Login gagal per 5 menit", func(t *security.Thresholds) *int { return &t.BruteForceThreshold }},
	{"RateAnomalyFloor", "Lonjakan permintaan per menit", func(t *security.Thresholds) *int { return &t.RateAnomalyFloor }},
	{"PathScanUniqueThresh", "Path berbeda saat pemindaian", func(t *security.Thresholds) *int { return &t.PathScanUniqueThresh }},
	{"HTTPAbusePostPerWindow", "POST per menit", func(t *security.Thresholds) *int { return &t.HTTPAbusePostPerWindow }},
	{"HTTPAbuse4xxPerWindow", "Jawaban 4xx per menit", func(t *security.Thresholds) *int { return &t.HTTPAbuse4xxPerWindow }},
	{"HTTPAbuse5xxPerWindow", "Jawaban 5xx per menit", func(t *security.Thresholds) *int { return &t.HTTPAbuse5xxPerWindow }},
	{"HTTPAbuseBurstCount", "Ledakan permintaan per 10 detik", func(t *security.Thresholds) *int { return &t.HTTPAbuseBurstCount }},
	{"RateLimitedThreshold", "Jawaban 429 per 5 menit", func(t *security.Thresholds) *int { return &t.RateLimitedThreshold }},
}

type tmThreshold struct{ Name, Label, Value string }

type tmForm struct {
	Thresholds                         []tmThreshold
	Kind, Pool, RPS, IPs, Since, Until string
	ExcludeStatic, IgnoreCF            bool
}

type tmBar struct {
	X, Width, PassY, PassH, RefuseY, RefuseH int
	Label                                    string
}

type timeMachineView struct {
	Chrome
	Error          string
	Form           tmForm
	Pools          []string
	From, To       string
	Skipped        []haproxylog.ArchiveFile
	Job            *timemachine.Job
	Running        bool
	Jobs           []timemachine.Job
	Bars           []tmBar
	Percent        string
	UnassessedPart string
	ApplyURL       string
	CanPropose     bool
}

func (h *TimeMachine) pools() []string {
	content, err := h.Service.Config.Active()
	if err != nil {
		return nil
	}
	var out []string
	for _, p := range haproxycfg.Parse(content).Pools {
		out = append(out, p.Name)
	}
	return out
}

func share(part, whole int) string {
	if whole == 0 {
		return "0%"
	}
	return strconv.FormatFloat(float64(part)*100/float64(whole), 'f', 1, 64) + "%"
}

// bars scales the hourly counts into a 600x90 drawing.
func bars(hours []timemachine.Hour) []tmBar {
	const width, height = 600, 90
	most := 1
	for _, h := range hours {
		most = max(most, h.Passed+h.Refused)
	}
	out := make([]tmBar, len(hours))
	for i, h := range hours {
		x := i * width / len(hours)
		refused := h.Refused * height / most
		if h.Refused > 0 {
			refused = max(refused, 1)
		}
		passed := min(h.Passed*height/most, height-refused)
		out[i] = tmBar{X: x, Width: max((i+1)*width/len(hours)-x-1, 1),
			PassY: height - passed, PassH: passed, RefuseY: height - passed - refused, RefuseH: refused,
			Label: fmt.Sprintf("%s: %d diterima, %d ditolak", h.At.Format("02 Jan 15:00"), h.Passed, h.Refused)}
	}
	return out
}

// thresholdFields fills the inputs from t.
func thresholdFields(t security.Thresholds) []tmThreshold {
	out := make([]tmThreshold, len(tmThresholds))
	for i, f := range tmThresholds {
		out[i] = tmThreshold{f.Name, f.Label, strconv.Itoa(*f.of(&t))}
	}
	return out
}

func (h *TimeMachine) render(w http.ResponseWriter, r *http.Request, status int, form tmForm, problem string) {
	if form.Thresholds == nil {
		form.Thresholds = thresholdFields(security.DefaultThresholds())
	}
	v := &timeMachineView{Chrome: NewChrome(r, "attacks"), Error: problem, Form: form, Pools: h.pools(), Jobs: h.Runner.List()}
	files, err := haproxylog.Archive(h.Runner.LogPath)
	if err != nil && v.Error == "" {
		v.Error = "Log tidak bisa dibaca: " + err.Error()
	}
	for _, f := range files {
		if f.Skipped != "" {
			v.Skipped = append(v.Skipped, f)
			continue
		}
		if v.From == "" && !f.From.IsZero() {
			v.From = f.From.Format("02 Jan 2006 15:04")
		}
		v.To = f.To.Format("02 Jan 2006 15:04")
	}
	if job, ok := h.Runner.Get(r.URL.Query().Get("id")); ok {
		v.Job, v.Running = &job, job.State == timemachine.StateRunning
		for _, f := range job.Files {
			if f.Skipped != "" && !slices.ContainsFunc(v.Skipped, func(s haproxylog.ArchiveFile) bool { return s.Path == f.Path }) {
				v.Skipped = append(v.Skipped, f)
			}
		}
		if rep := job.Report; rep != nil {
			v.Bars = bars(rep.Hours)
			v.Percent = share(rep.Refused, rep.Assessed)
			v.UnassessedPart = share(rep.Unassessed, rep.Assessed+rep.Unassessed)
			// The links lead to the existing forms, which do their own checks.
			if job.Spec.Kind == timemachine.KindRate && v.User.Role.Can(store.CapManageConfig) && rep.Assessed > 0 {
				q := url.Values{"rps": {strconv.Itoa(job.Spec.RPS)}}
				if job.Spec.ExcludeStatic {
					q.Set("exclude_static", "1")
				} else {
					q.Set("exclude_static", "0")
				}
				q.Set("ignore_cf", "0")
				if job.Spec.IgnoreCloudflare {
					q.Set("ignore_cf", "1")
				}
				v.ApplyURL = "/pools/" + url.PathEscape(job.Spec.Pool) + "?" + q.Encode() + "#batas-laju"
			}
			// Only single addresses can be proposed, never a whole range.
			v.CanPropose = job.Spec.Kind == timemachine.KindBlock && v.User.Role.Can(store.CapRuntimeControl)
		}
	}
	w.WriteHeader(status)
	renderTemplate(w, h.Templates, "timemachine.html", v)
}

// Page serves GET /security/simulate.
func (h *TimeMachine) Page(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	form := tmForm{Kind: timemachine.KindRate, Pool: q.Get("pool"), RPS: q.Get("rps"), ExcludeStatic: true, IgnoreCF: true}
	if form.RPS == "" {
		form.RPS = "200"
	}
	if job, ok := h.Runner.Get(q.Get("id")); ok {
		form = formOf(job.Spec)
	}
	h.render(w, r, http.StatusOK, form, "")
}

func formOf(s timemachine.Spec) tmForm {
	f := tmForm{Kind: s.Kind, Pool: s.Pool, RPS: strconv.Itoa(s.RPS), ExcludeStatic: s.ExcludeStatic, IgnoreCF: s.IgnoreCloudflare}
	if s.Kind == timemachine.KindDetect {
		f.Thresholds = thresholdFields(s.Thresholds)
	}
	ips := make([]string, len(s.Block))
	for i, p := range s.Block {
		ips[i] = p.String()
	}
	f.IPs = strings.Join(ips, "\n")
	if !s.Since.IsZero() {
		f.Since = s.Since.Format("2006-01-02")
	}
	if !s.Until.IsZero() {
		f.Until = s.Until.AddDate(0, 0, -1).Format("2006-01-02")
	}
	return f
}

// parsePrefix reads an address or a CIDR range.
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

// ReadPrefixes is the allowlist file as ranges; a missing file is an empty list.
func ReadPrefixes(path string) []netip.Prefix {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if p, err := parsePrefix(strings.TrimSpace(line)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// ReadHosts is the first word of each line of a HAProxy host map.
func ReadHosts(path string) map[string]bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) > 0 && !strings.HasPrefix(f[0], "#") {
			out[haproxylog.NormalizeHost(f[0])] = true
		}
	}
	return out
}

func (h *TimeMachine) spec(f tmForm) (timemachine.Spec, error) {
	s := timemachine.Spec{Kind: f.Kind, ExcludeStatic: f.ExcludeStatic, IgnoreCloudflare: f.IgnoreCF}
	for _, d := range []struct {
		value string
		to    *time.Time
		days  int
	}{{f.Since, &s.Since, 0}, {f.Until, &s.Until, 1}} {
		if d.value == "" {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02", d.value, time.Local)
		if err != nil {
			return s, errors.New("tanggal harus berbentuk TTTT-BB-HH")
		}
		*d.to = t.AddDate(0, 0, d.days)
	}
	if !s.Since.IsZero() && !s.Until.IsZero() && !s.Since.Before(s.Until) {
		return s, errors.New("tanggal awal lebih akhir dari tanggal akhir")
	}
	switch f.Kind {
	case timemachine.KindRate:
		rps, err := strconv.Atoi(strings.TrimSpace(f.RPS))
		if err != nil || rps < 1 || rps > maxSimulatedRPS {
			return s, errors.New("batas harus angka 1 sampai 1000000")
		}
		content, err := h.Service.Config.Active()
		if err != nil {
			return s, errors.New("konfigurasi aktif tidak bisa dibaca")
		}
		pool, ok := haproxycfg.Parse(content).Pool(f.Pool)
		if !ok {
			return s, fmt.Errorf("kelompok %q tidak ada", f.Pool)
		}
		s.Pool, s.RPS = pool.Name, rps
		if rl := pool.RateLimit; rl != nil {
			s.ActiveRPS, s.ActiveExcludeStatic, s.ActiveIgnoreCF = rl.RPS, rl.ExcludeStatic, rl.IgnoreCloudflare
			s.ActiveIPv4Only = rl.IPv4Only
			s.ActiveSince = h.limitChanged(pool.Name)
		}
	case timemachine.KindBlock:
		for _, field := range strings.FieldsFunc(f.IPs, func(c rune) bool { return strings.ContainsRune(", \t\r\n", c) }) {
			p, err := parsePrefix(field)
			if err != nil {
				return s, fmt.Errorf("%q bukan IP atau CIDR", field)
			}
			s.Block = append(s.Block, p)
		}
		if len(s.Block) == 0 || len(s.Block) > maxSimulatedList {
			return s, fmt.Errorf("isi 1 sampai %d IP atau CIDR", maxSimulatedList)
		}
	case timemachine.KindDetect:
		if s.Since.IsZero() {
			return s, errors.New("pilih tanggal untuk simulasi detektor")
		}
		if s.Until.IsZero() {
			s.Until = s.Since.AddDate(0, 0, 1)
		}
		if s.Until.After(s.Since.AddDate(0, 0, 1)) {
			return s, errors.New("simulasi detektor dibatasi satu hari")
		}
		s.Thresholds = security.DefaultThresholds()
		for _, field := range f.Thresholds {
			n, err := strconv.Atoi(strings.TrimSpace(field.Value))
			if err != nil || n < 1 || n > maxSimulatedRPS {
				return s, fmt.Errorf("%s harus angka 1 sampai %d", field.Label, maxSimulatedRPS)
			}
			for _, known := range tmThresholds {
				if known.Name == field.Name {
					*known.of(&s.Thresholds) = n
				}
			}
		}
	default:
		return s, errors.New("jenis simulasi tidak dikenal")
	}
	return s, nil
}

// limitChanged is when the pool's limit was last set, zero when the audit log
// no longer remembers.
func (h *TimeMachine) limitChanged(pool string) time.Time {
	entries, err := h.Audit.ListAudit(store.AuditFilter{Action: "pool.rate_limit.set", Limit: 1000})
	if err != nil {
		return time.Time{}
	}
	for _, e := range entries { // newest first
		if e.Target == pool {
			return e.Timestamp
		}
	}
	return time.Time{}
}

// Start serves POST /api/simulate.
func (h *TimeMachine) Start(w http.ResponseWriter, r *http.Request) {
	form := tmForm{Kind: r.PostFormValue("kind"), Pool: r.PostFormValue("pool"), RPS: r.PostFormValue("rps"),
		IPs: r.PostFormValue("ips"), Since: r.PostFormValue("since"), Until: r.PostFormValue("until"),
		ExcludeStatic: r.PostFormValue("exclude_static") == "1", IgnoreCF: r.PostFormValue("ignore_cf") == "1"}
	form.Thresholds = thresholdFields(security.DefaultThresholds())
	for i, f := range form.Thresholds {
		if v := r.PostFormValue("t_" + f.Name); v != "" {
			form.Thresholds[i].Value = v
		}
	}
	s, err := h.spec(form)
	if err != nil {
		h.render(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	id, err := h.Runner.Start(s)
	if errors.Is(err, timemachine.ErrBusy) {
		h.render(w, r, http.StatusConflict, form, "Simulasi lain sedang berjalan. Tunggu selesai atau batalkan.")
		return
	}
	if err != nil {
		h.render(w, r, http.StatusInternalServerError, form, err.Error())
		return
	}
	http.Redirect(w, r, "/security/simulate?id="+id, http.StatusSeeOther)
}

// Status serves GET /api/simulate/{id}.
func (h *TimeMachine) Status(w http.ResponseWriter, r *http.Request) {
	job, ok := h.Runner.Get(r.PathValue("id"))
	if !ok {
		writeAPIJSON(w, http.StatusNotFound, APIResponse{Error: "simulation not found"})
		return
	}
	writeAPIJSON(w, http.StatusOK, APIResponse{Success: true, Data: map[string]any{
		"id": job.ID, "state": job.State, "progress": job.Progress, "error": job.Err, "report": job.Report,
	}})
}

// Cancel serves POST /api/simulate/{id}/cancel.
func (h *TimeMachine) Cancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h.Runner.Cancel(id)
	http.Redirect(w, r, "/security/simulate?id="+url.QueryEscape(id), http.StatusSeeOther)
}

// TimeMachineFacts is what a report needs to know about an address.
type TimeMachineFacts struct {
	Events interface {
		ListSecurityEvents(store.SecurityFilter) ([]store.SecurityEvent, int, error)
		GetIPIntel(string) (store.IPIntel, error)
	}
	Geo interface{ Lookup(string) geoip.Info } // nil without a GeoIP database
}

// Suspicious reports a security event of medium severity or worse, or a bad
// reputation. An address that cannot be checked is not vouched for.
func (f TimeMachineFacts) Suspicious(ip string) bool {
	events, _, err := f.Events.ListSecurityEvents(store.SecurityFilter{SubjectType: "ip", Subject: ip, Limit: 100})
	if err != nil {
		return true
	}
	for _, e := range events {
		switch e.Severity {
		case "medium", "high", "critical":
			return true
		}
	}
	intel, err := f.Events.GetIPIntel(ip)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	return err != nil || intel.AbuseScore >= 50
}

// Country names the address's country, "" when unknown.
func (f TimeMachineFacts) Country(ip string) string {
	if f.Geo == nil {
		return ""
	}
	return f.Geo.Lookup(ip).CountryName
}
