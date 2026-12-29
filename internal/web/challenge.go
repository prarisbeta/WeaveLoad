package web

import (
	"errors"
	"fmt"
	"html/template"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/security/crawler"
	"haproxy-gui/internal/store"
)

// ChallengePage serves the browser check page. What it shows is read from the
// list files and the config, so it cannot disagree with what HAProxy runs.
type ChallengePage struct {
	Service                     *PoolService
	Rollup                      RollupReader
	Templates                   *template.Template
	OnPath, LogPath, ExemptPath string
	HTTPMap, HTTPSMap           string
	Now                         func() time.Time // nil means time.Now
}

type challengeRow struct {
	Domain, Mode string // Mode: "off", "log" or "check"
	Day          int
}

type challengePageView struct {
	Chrome
	Notice, Exempt string
	Rows           []challengeRow
	CanSave        bool
	Drift          bool     // the lists name domains the config no longer checks
	Missing        []string // public frontends without the rule

	Failed, MarksOff bool
}

// isEntry reports whether a list file line holds a value.
func isEntry(line string) bool {
	line = strings.TrimSpace(line)
	return line != "" && !strings.HasPrefix(line, "#")
}

// domains are the hosts of both routing maps plus those already in a list, so
// a domain removed from the maps can still be turned off.
func (p *ChallengePage) domains(listedIn ...map[string]bool) ([]string, error) {
	all := map[string]bool{}
	for _, path := range []string{p.HTTPMap, p.HTTPSMap} {
		lines, _, err := listed(path)
		if err != nil {
			return nil, err
		}
		for line := range lines {
			all[strings.ToLower(strings.Fields(line)[0])] = true
		}
	}
	for _, set := range listedIn {
		maps.Copy(all, set)
	}
	return slices.Sorted(maps.Keys(all)), nil
}

// View is the data of the page.
func (p *ChallengePage) View(r *http.Request, c Chrome, notice string) *challengePageView {
	v := &challengePageView{Chrome: c, Notice: notice, CanSave: c.User.Role.Can(store.CapManageConfig)}
	content, err := p.Service.Config.Active()
	if err != nil {
		content = ""
	}
	v.MarksOff = !haproxycfg.HasLayerMarks(content)
	onRule, logRule := haproxycfg.ChallengeRules(content)
	checked, _, errOn := listed(p.OnPath)
	logged, _, errLog := listed(p.LogPath)
	_, exempt, errEx := listed(p.ExemptPath)
	for _, line := range strings.Split(string(exempt), "\n") {
		if isEntry(line) {
			v.Exempt += strings.TrimSpace(line) + "\n"
		}
	}
	domains, errMap := p.domains(checked, logged)
	if errors.Join(errOn, errLog, errEx, errMap) != nil {
		// Saving an incomplete form would turn domains off.
		v.Notice, v.CanSave = "Gagal: daftar domain tidak bisa dibaca.", false
	}
	v.Drift = (len(checked) > 0 && !onRule) || (len(logged) > 0 && !logRule)
	if !v.Drift {
		v.Missing = haproxycfg.ChallengeMissing(content, publicFrontends(content), len(checked) > 0, len(logged) > 0)
	}

	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	counts, err := p.Rollup.Counts(store.RollupQuery{From: now().Add(-24 * time.Hour).Truncate(time.Hour)})
	v.Failed = err != nil
	day := map[string]int{}
	for _, n := range counts {
		if n.Layer == "challenge" || n.Layer == "challengelog" {
			day[n.Site] += n.N
		}
	}
	for _, domain := range domains {
		row := challengeRow{Domain: domain, Mode: "off", Day: day[domain]}
		switch {
		case onRule && checked[domain]:
			row.Mode = "check"
		case logRule && logged[domain]:
			row.Mode = "log"
		}
		v.Rows = append(v.Rows, row)
	}
	return v
}

// Page serves GET /security/challenge.
func (p *ChallengePage) Page(w http.ResponseWriter, r *http.Request) {
	renderTemplate(w, p.Templates, "challenge.html", p.View(r, NewChrome(r, "challenge"), takeFlash(w, r)))
}

// Guide serves GET /security/challenge/guide.
func (p *ChallengePage) Guide(w http.ResponseWriter, r *http.Request) {
	renderTemplate(w, p.Templates, "challenge_guide.html", NewChrome(r, "challenge"))
}

// GuideAll serves GET /guide, the guide to every feature.
func (p *ChallengePage) GuideAll(w http.ResponseWriter, r *http.Request) {
	renderTemplate(w, p.Templates, "guide.html", NewChrome(r, "guide"))
}

// choice reads the form into the three list files.
func (p *ChallengePage) choice(r *http.Request) (on, watch, exempt []byte, err error) {
	if err := r.ParseForm(); err != nil {
		return nil, nil, nil, errors.New("formulir tidak bisa dibaca")
	}
	checked, _, errOn := listed(p.OnPath)
	logged, _, errLog := listed(p.LogPath)
	known, errMap := p.domains(checked, logged)
	if err := errors.Join(errOn, errLog, errMap); err != nil {
		return nil, nil, nil, fmt.Errorf("daftar domain tidak bisa dibaca: %w", err)
	}
	on, watch, exempt = []byte{}, []byte{}, []byte{}
	for _, key := range slices.Sorted(maps.Keys(r.PostForm)) {
		domain, ok := strings.CutPrefix(key, "domain:")
		if !ok {
			continue
		}
		if !slices.Contains(known, domain) {
			return nil, nil, nil, fmt.Errorf("domain %q tidak ada di map host", domain)
		}
		switch mode := r.PostForm.Get(key); mode {
		case "check":
			on = append(on, domain+"\n"...)
		case "log":
			watch = append(watch, domain+"\n"...)
		case "off":
		default:
			return nil, nil, nil, fmt.Errorf("mode %q tidak dikenal", mode)
		}
	}
	for _, line := range strings.Split(r.PostForm.Get("exempt"), "\n") {
		if line = strings.TrimSpace(line); !isEntry(line) {
			continue
		}
		if !strings.HasPrefix(line, "/") || len(strings.Fields(line)) != 1 {
			return nil, nil, nil, fmt.Errorf("jalur %q harus diawali / dan tanpa spasi", line)
		}
		if line == "/" {
			return nil, nil, nil, errors.New("jalur / mengecualikan semua halaman; matikan domainnya saja")
		}
		exempt = append(exempt, line+"\n"...)
	}
	if len(on) > 0 && r.PostForm.Get("confirm_check") != "1" {
		return nil, nil, nil, errors.New("mode Cek menahan API dan webhook yang tidak dikecualikan; centang kotak konfirmasi")
	}
	routed, _, err := listed(p.HTTPSMap)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("map HTTPS tidak bisa dibaca: %w", err)
	}
	https := map[string]bool{}
	for line := range routed {
		https[strings.ToLower(strings.Fields(line)[0])] = true
	}
	for _, domain := range strings.Fields(string(on)) {
		if !https[domain] {
			return nil, nil, nil, fmt.Errorf("%s belum punya rute HTTPS, jadi mode Cek akan memutus situsnya; pakai Catat", domain)
		}
	}
	return on, watch, exempt, nil
}

func (p *ChallengePage) install(r *http.Request, on, watch, exempt []byte) error {
	p.Service.mu.Lock()
	defer p.Service.mu.Unlock()
	content, err := p.Service.Config.Active()
	if err != nil {
		return fmt.Errorf("konfigurasi aktif tidak bisa dibaca: %w", err)
	}
	wantOn, wantLog := len(on) > 0, len(watch) > 0
	names := publicFrontends(content)
	if len(names) == 0 && (wantOn || wantLog) {
		return errors.New("tidak ada frontend publik di konfigurasi")
	}
	var search []string
	for _, bot := range crawler.Known() {
		if bot.Search {
			search = append(search, bot.UAToken)
		}
	}
	updated, err := haproxycfg.SetChallengeBlock(content, names, wantOn, wantLog, search)
	if err != nil {
		return err
	}
	if o, l := haproxycfg.ChallengeRules(updated); o != wantOn || l != wantLog {
		return errors.New("tidak ada frontend HTTP publik yang bisa diberi aturan")
	}
	line := fmt.Sprintf("challenge check=%s log=%s", strings.Fields(string(on)), strings.Fields(string(watch)))
	return p.Service.installLists(r, "challenge", line, map[string][]byte{p.OnPath: on, p.LogPath: watch, p.ExemptPath: exempt}, updated, content)
}

// Save serves POST /api/challenge.
func (p *ChallengePage) Save(w http.ResponseWriter, r *http.Request) {
	on, watch, exempt, err := p.choice(r)
	if err == nil {
		err = p.install(r, on, watch, exempt)
	}
	if err != nil {
		redirectPolicy(w, r, "Gagal: "+err.Error())
		return
	}
	redirectPolicy(w, r, "Pilihan cek browser diterapkan.")
}
