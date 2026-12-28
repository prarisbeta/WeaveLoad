package web

import (
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/security/crawler"
	"haproxy-gui/internal/store"
)

var captureLen = regexp.MustCompile(`(?i)capture request header User-Agent len (\d+)`)

// CrawlerPage serves the bot page. What it shows is read from the list files
// and the config, so it cannot disagree with what HAProxy runs.
type CrawlerPage struct {
	Service           *PoolService
	Rollup            RollupReader
	Templates         *template.Template
	DenyPath, LogPath string
	Now               func() time.Time // nil means time.Now
}

type botRow struct {
	Name, Token, Action string // Action: "allow", "log" or "deny"
	Search              bool
	Day, Week           int
}

type botsView struct {
	Chrome
	Notice  string
	Rows    []botRow
	CanSave bool
	Drift   bool // the lists name bots the config no longer acts on

	NoCapture, Failed, MarksOff bool

	Missing      []string // public frontends without a rule the lists call for
	TrapLimits   bool     // the bot traps also act on AI crawlers
	ShortCapture bool     // User-Agent is cut too short to find every bot
}

// listed reads a list file into the set of tokens it holds.
func listed(path string) (map[string]bool, []byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]bool{}, []byte{}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	set := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			set[line] = true
		}
	}
	return set, raw, nil
}

// View is the data of the page.
func (p *CrawlerPage) View(r *http.Request, c Chrome, notice string) *botsView {
	v := &botsView{Chrome: c, Notice: notice, CanSave: c.User.Role.Can(store.CapManageConfig), MarksOff: true}
	content, err := p.Service.Config.Active()
	if err != nil {
		content = ""
	}
	v.MarksOff = !haproxycfg.HasLayerMarks(content)
	v.NoCapture = !strings.Contains(strings.ToLower(content), "capture request header user-agent")
	denyOn, logOn := haproxycfg.CrawlerRules(content)
	denied, _, errDeny := listed(p.DenyPath)
	logged, _, errLog := listed(p.LogPath)
	if errDeny != nil || errLog != nil {
		v.Notice = "Gagal: daftar bot tidak bisa dibaca."
	}
	v.Drift = (len(denied) > 0 && !denyOn) || (len(logged) > 0 && !logOn)
	if !v.Drift {
		v.Missing = haproxycfg.CrawlerMissing(content, publicFrontends(content), len(denied) > 0, len(logged) > 0)
	}
	v.TrapLimits = strings.Contains(content, "acl gui_ai_crawler ")
	for _, m := range captureLen.FindAllStringSubmatch(content, -1) {
		if n, _ := strconv.Atoi(m[1]); n < 256 {
			v.ShortCapture = true
		}
	}

	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	counts := func(window time.Duration) map[string]int {
		top, err := p.Rollup.Top("bot", store.RollupQuery{From: now().Add(-window).Truncate(time.Hour)}, 100)
		if err != nil {
			v.Failed = true
		}
		out := map[string]int{}
		for _, t := range top {
			out[t.Value] = t.N
		}
		return out
	}
	day, week := counts(24*time.Hour), counts(7*24*time.Hour)

	for _, bot := range crawler.Known() {
		row := botRow{Name: bot.Name, Token: bot.UAToken, Action: "allow", Search: bot.Search, Day: day[bot.Name], Week: week[bot.Name]}
		switch {
		case denyOn && denied[bot.UAToken]:
			row.Action = "deny"
		case logOn && logged[bot.UAToken]:
			row.Action = "log"
		}
		v.Rows = append(v.Rows, row)
	}
	slices.SortStableFunc(v.Rows, func(a, b botRow) int { return b.Week - a.Week })
	return v
}

// Page serves GET /security/bots.
func (p *CrawlerPage) Page(w http.ResponseWriter, r *http.Request) {
	renderTemplate(w, p.Templates, "bots.html", p.View(r, NewChrome(r, "bots"), takeFlash(w, r)))
}

// botChoice reads the form into the two list files.
func botChoice(r *http.Request) (deny, watch []byte, err error) {
	if err := r.ParseForm(); err != nil {
		return nil, nil, errors.New("formulir tidak bisa dibaca")
	}
	known := crawler.Known()
	choice := map[string]string{}
	for key, values := range r.PostForm {
		name, ok := strings.CutPrefix(key, "bot:")
		if !ok {
			continue
		}
		at := slices.IndexFunc(known, func(c crawler.Crawler) bool { return c.Name == name })
		action := values[0]
		switch {
		case at < 0:
			return nil, nil, fmt.Errorf("bot %q tidak dikenal", name)
		case action != "allow" && action != "log" && action != "deny":
			return nil, nil, fmt.Errorf("tindakan %q tidak dikenal", action)
		case action == "deny" && known[at].Search && r.PostForm.Get("confirm_search") != "1":
			return nil, nil, fmt.Errorf("menolak %s bisa menghilangkan situs dari hasil pencarian; centang kotak konfirmasi", name)
		}
		choice[name] = action
	}
	deny, watch = []byte{}, []byte{}
	for _, bot := range known {
		switch choice[bot.Name] {
		case "deny":
			deny = append(deny, bot.UAToken+"\n"...)
		case "log":
			watch = append(watch, bot.UAToken+"\n"...)
		}
	}
	return deny, watch, nil
}

// install writes both lists and applies the config. On failure the old lists
// come back and are loaded again.
func (p *CrawlerPage) install(r *http.Request, deny, watch []byte) error {
	p.Service.mu.Lock()
	defer p.Service.mu.Unlock()
	content, err := p.Service.Config.Active()
	if err != nil {
		return fmt.Errorf("konfigurasi aktif tidak bisa dibaca: %w", err)
	}
	on := len(deny)+len(watch) > 0
	names := publicFrontends(content)
	if len(names) == 0 && on {
		return errors.New("tidak ada frontend publik di konfigurasi")
	}
	updated, err := haproxycfg.SetCrawlerBlock(content, names, len(deny) > 0, len(watch) > 0)
	if err != nil {
		return err
	}
	if d, l := haproxycfg.CrawlerRules(updated); d != (len(deny) > 0) || l != (len(watch) > 0) {
		return errors.New("tidak ada frontend HTTP publik yang bisa diberi aturan")
	}
	_, oldDeny, err := listed(p.DenyPath)
	if err != nil {
		return fmt.Errorf("daftar lama tidak bisa dibaca: %w", err)
	}
	_, oldLog, err := listed(p.LogPath)
	if err != nil {
		return fmt.Errorf("daftar lama tidak bisa dibaca: %w", err)
	}
	write := func(deny, watch []byte) error {
		return errors.Join(writeList(p.DenyPath, deny), writeList(p.LogPath, watch))
	}
	// The apply helper reloads on its own roll-back while the new lists are
	// still on disk, so the old config is applied once more after it.
	restore := func() string {
		if err := write(oldDeny, oldLog); err != nil {
			return " Daftar lama tidak bisa dikembalikan: " + err.Error()
		}
		res, ok, fail := p.Service.apply(r, "bots.restore", "frontend", "previous bot lists loaded again", content)
		switch {
		case fail != nil && !fail.applied:
			return " Daftar lama belum dimuat ulang: " + fail.msg
		case fail == nil && !ok:
			return " Daftar lama belum dimuat ulang: " + res.Message
		}
		return ""
	}
	if err := write(deny, watch); err != nil {
		return fmt.Errorf("daftar tidak bisa ditulis: %w", errors.Join(err, write(oldDeny, oldLog)))
	}
	line := fmt.Sprintf("bots deny=%s log=%s", strings.Fields(string(deny)), strings.Fields(string(watch)))
	res, ok, fail := p.Service.applyConfig(r, "bots.save", "frontend", line, updated)
	switch {
	case fail != nil && fail.applied:
		return fmt.Errorf("%w, tetapi: %s", errApplied, fail.msg)
	case fail != nil:
		return errors.New(fail.msg + restore())
	case !ok:
		return errors.New(res.Message + restore())
	}
	return nil
}

// Save serves POST /api/bots.
func (p *CrawlerPage) Save(w http.ResponseWriter, r *http.Request) {
	deny, watch, err := botChoice(r)
	if err == nil {
		err = p.install(r, deny, watch)
	}
	if err != nil {
		redirectPolicy(w, r, "Gagal: "+err.Error())
		return
	}
	redirectPolicy(w, r, "Pilihan bot diterapkan.")
}
