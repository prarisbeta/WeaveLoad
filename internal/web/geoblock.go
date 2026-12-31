package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

const geoMaxRules = 20

const (
	// shortcut: a million ranges costs HAProxy about 200 MB, more than that
	// needs a server sized for it.
	geoLimit      = 1000000
	geoDraft      = "geo_draft" // cookie holding a choice that was refused
	geoSettingKey = "geo_block"
)

// GeoBlockSetting is the single choice older versions stored; rules() reads it.
type GeoBlockSetting struct {
	Mode      string    `json:"mode"`
	Countries []string  `json:"countries,omitempty"`
	ASNs      []uint    `json:"asns,omitempty"`
	Ranges    int       `json:"ranges"`
	BuiltAt   time.Time `json:"built_at"`
	Error     string    `json:"error,omitempty"` // why the last rebuild kept the old list
}

// GeoLists is the part of *geoip.Locator the page needs.
type GeoLists interface {
	Loaded() bool
	Built() time.Time
	Prefixes(countries []string, asns []uint, limit int) ([]netip.Prefix, error)
	Lookup(ip string) geoip.Info
}

// GeoSettings is the part of *store.Store that keeps the choice.
type GeoSettings interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
}

// GeoBlock serves the country and network page.
type GeoBlock struct {
	Service   *PoolService
	Settings  GeoSettings
	Lists     GeoLists // nil without a GeoIP database
	Templates *template.Template
	ListPath  string
	AllowPath string
	Now       func() time.Time // nil means time.Now
}

func (g *GeoBlock) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *GeoBlock) ready() bool { return g.Lists != nil && g.Lists.Loaded() }

type geoCountry struct {
	Code, Name string
	Chosen     bool
}

type geoPoolChoice struct {
	Name   string
	Chosen bool
}

// geoRuleRow is one rule as the list shows it.
type geoRuleRow struct {
	ID                                             int
	Action, Match                                  string
	Countries, Networks, Pools, Missing, AppliedIn []string
	Ranges                                         int
	Inactive                                       bool // every pool it names is gone
}

type geoRuleForm struct {
	ID                         int
	Action, Match, Scope, ASNs string
	Countries                  []geoCountry
	Pools                      []geoPoolChoice
}

type geoView struct {
	Chrome
	Notice, LoadError        string
	Rules                    []geoRuleRow
	Form                     geoRuleForm
	Ready, CanSave, MarksOff bool
	Drift                    bool // the config does not do what the rules say
	Database, BuiltAt, Error string
}

func countryNames(codes []string) []string {
	var out []string
	for _, country := range isoCountries {
		if slices.Contains(codes, country.Code) {
			out = append(out, country.Name+" ("+country.Code+")")
		}
	}
	return out
}

// View is the data of the page.
func (g *GeoBlock) View(r *http.Request, c Chrome, notice string) *geoView {
	v := &geoView{Chrome: c, Notice: notice, Ready: g.ready(), CanSave: c.User.Role.Can(store.CapManageConfig)}
	all, err := g.rules()
	if err != nil {
		v.LoadError, v.CanSave, all = err.Error(), false, GeoRules{}
	}
	v.Error = all.Error
	if !all.BuiltAt.IsZero() {
		v.BuiltAt = all.BuiltAt.Format("02 Jan 2006 15:04")
	}
	if v.Ready {
		if built := g.Lists.Built(); !built.IsZero() {
			v.Database = built.Format("02 Jan 2006")
		}
	}

	var eligible []string
	applied := map[int][]string{}
	content, err := g.Service.Config.Active()
	if err != nil {
		// Without the config neither pools nor what is applied can be told.
		v.LoadError, v.CanSave, all.Rules = "konfigurasi aktif tidak bisa dibaca: "+err.Error(), false, nil
	} else {
		names := publicFrontends(content)
		eligible, applied = haproxycfg.GeoPools(content, names), haproxycfg.GeoApplied(content)
		v.MarksOff = !haproxycfg.HasLayerMarks(content)
		// The block of the old setting carries no rule number.
		if all.Legacy && len(applied[1]) == 0 && haproxycfg.GeoMode(content) != "off" {
			applied[1] = names
		}
		// A config from before the first save has the old block, not ours.
		if !all.Legacy && v.LoadError == "" {
			want, err := g.generate(content, all)
			v.Drift = err != nil || !maps.Equal(haproxycfg.GeoBlocks(want), haproxycfg.GeoBlocks(content))
		}
	}

	for _, rule := range all.Rules {
		row := geoRuleRow{
			ID: rule.ID, Action: rule.Action, Match: rule.Match, Ranges: rule.Ranges, AppliedIn: applied[rule.ID],
			Countries: countryNames(rule.Countries), Networks: asNames(rule.ASNs),
		}
		for _, pool := range rule.Pools {
			if slices.Contains(eligible, pool) {
				row.Pools = append(row.Pools, pool)
			} else {
				row.Missing = append(row.Missing, pool)
			}
		}
		row.Inactive = len(rule.Pools) > 0 && len(row.Pools) == 0 && len(row.AppliedIn) == 0
		v.Rules = append(v.Rules, row)
	}

	// The form is a new rule, the one being edited, or a refused choice.
	form := GeoRuleSetting{GeoRule: haproxycfg.GeoRule{Action: "log", Match: "list"}}
	edit, _ := strconv.Atoi(r.URL.Query().Get("edit"))
	if i := slices.IndexFunc(all.Rules, func(x GeoRuleSetting) bool { return x.ID == edit }); i >= 0 {
		form = all.Rules[i]
	}
	scope := "all"
	if len(form.Pools) > 0 {
		scope = "pools"
	}
	if cookie, err := r.Cookie(geoDraft); err == nil {
		var draft geoDraftChoice
		if raw, err := url.QueryUnescape(cookie.Value); err == nil && json.Unmarshal([]byte(raw), &draft) == nil {
			form, scope = draft.GeoRuleSetting, draft.Scope
		}
	}
	v.Form = geoRuleForm{ID: form.ID, Action: form.Action, Match: form.Match, Scope: scope, ASNs: strings.Join(asNames(form.ASNs), "\n")}
	for _, country := range isoCountries {
		v.Form.Countries = append(v.Form.Countries, geoCountry{country.Code, country.Name, slices.Contains(form.Countries, country.Code)})
	}
	// Chosen ones first, so the choice is visible without scrolling the list.
	slices.SortStableFunc(v.Form.Countries, func(a, b geoCountry) int {
		switch {
		case a.Chosen == b.Chosen:
			return 0
		case a.Chosen:
			return -1
		}
		return 1
	})
	for _, pool := range eligible {
		v.Form.Pools = append(v.Form.Pools, geoPoolChoice{pool, slices.Contains(form.Pools, pool)})
	}
	return v
}

func asNames(numbers []uint) []string {
	out := make([]string, len(numbers))
	for i, n := range numbers {
		out[i] = "AS" + strconv.FormatUint(uint64(n), 10)
	}
	return out
}

// Page serves GET /security/geo.
func (g *GeoBlock) Page(w http.ResponseWriter, r *http.Request) {
	view := g.View(r, NewChrome(r, "geo"), takeFlash(w, r))
	http.SetCookie(w, &http.Cookie{Name: geoDraft, Path: "/security/geo", MaxAge: -1})
	renderTemplate(w, g.Templates, "geo.html", view)
}

// geoDraftChoice is a refused choice, kept so the form can show it again.
type geoDraftChoice struct {
	GeoRuleSetting
	Scope string `json:"scope"`
}

// geoChoice reads the form.
func geoChoice(r *http.Request) (geoDraftChoice, error) {
	var s geoDraftChoice
	if err := r.ParseForm(); err != nil {
		return s, errors.New("formulir tidak bisa dibaca")
	}
	s.ID, _ = strconv.Atoi(r.PostForm.Get("id"))
	s.Action, s.Match, s.Scope = r.PostForm.Get("action"), r.PostForm.Get("match"), r.PostForm.Get("scope")
	switch {
	case s.Action != "log" && s.Action != "deny":
		return s, errors.New("aksi tidak dikenal")
	case s.Match != "list" && s.Match != "rest":
		return s, errors.New("sasaran tidak dikenal")
	case s.Scope != "all" && s.Scope != "pools":
		return s, errors.New("cakupan tidak dikenal")
	case s.Match == "rest" && s.Action != "log":
		return s, errors.New("\"semua pengunjung lain\" hanya boleh dicatat, tidak boleh ditolak")
	}
	if s.Scope == "pools" {
		for _, pool := range r.PostForm["pool"] {
			if !slices.Contains(s.Pools, pool) {
				s.Pools = append(s.Pools, pool)
			}
		}
		if len(s.Pools) == 0 {
			return s, errors.New("pilih minimal satu pool")
		}
	}
	if s.Match == "rest" {
		return s, nil
	}
	for _, code := range r.PostForm["country"] {
		code = strings.ToUpper(strings.TrimSpace(code))
		known := slices.ContainsFunc(isoCountries, func(c struct{ Code, Name string }) bool { return c.Code == code })
		if !known {
			return s, fmt.Errorf("kode negara %q tidak dikenal", code)
		}
		if !slices.Contains(s.Countries, code) {
			s.Countries = append(s.Countries, code)
		}
	}
	for _, field := range strings.FieldsFunc(r.PostForm.Get("asns"), func(c rune) bool { return strings.ContainsRune(", \t\r\n", c) }) {
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(field), "AS"), 10, 32)
		if err != nil || n == 0 {
			return s, fmt.Errorf("ASN %q bukan angka", field)
		}
		if !slices.Contains(s.ASNs, uint(n)) {
			s.ASNs = append(s.ASNs, uint(n))
		}
	}
	return s, nil
}

// build returns the ranges of a choice.
func (g *GeoBlock) build(s GeoRuleSetting, limit int) ([]netip.Prefix, error) {
	if !g.ready() {
		return nil, errors.New("database GeoIP belum dimuat, setel KONSOLGW_GEOIP=dbip")
	}
	if len(s.Countries) == 0 && len(s.ASNs) == 0 {
		return nil, errors.New("pilih minimal satu negara atau ASN")
	}
	ranges, err := g.Lists.Prefixes(s.Countries, s.ASNs, limit)
	switch {
	case errors.Is(err, geoip.ErrTooManyPrefixes):
		return nil, errors.New("seluruh aturan menghasilkan lebih dari 1.000.000 rentang IP")
	case errors.Is(err, geoip.ErrNoDatabase):
		return nil, errors.New("database negara atau ASN untuk pilihan ini tidak dimuat, periksa KONSOLGW_GEOIP")
	case err != nil:
		return nil, err
	case len(ranges) == 0:
		return nil, errors.New("pilihan itu tidak menghasilkan satu rentang IP pun")
	}
	return ranges, nil
}

// adminIP is the address the admin really comes from. Behind HAProxy the
// connection is from loopback, and HAProxy appends the client as the last
// X-Forwarded-For value; earlier values are whatever the client sent.
func adminIP(r *http.Request) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(clientIP(r))
	if err != nil {
		return netip.Addr{}, false
	}
	if addr = addr.Unmap(); !addr.IsLoopback() {
		return addr, true
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return netip.Addr{}, false
	}
	parts := strings.Split(values[len(values)-1], ",")
	addr, err = netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1]))
	if err != nil || addr.Unmap().IsLoopback() {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// allowed reports whether the allowlist file covers ip.
func allowed(path string, ip netip.Addr) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if p, err := netip.ParsePrefix(line); err == nil && p.Contains(ip) {
			return true
		}
		if a, err := netip.ParseAddr(line); err == nil && a == ip {
			return true
		}
	}
	return false
}

// selfBlock refuses a list that would shut out the admin who saves it.
func (g *GeoBlock) selfBlock(r *http.Request, ranges []netip.Prefix) error {
	ip, ok := adminIP(r)
	if !ok {
		return errors.New("alamat IP Anda tidak diketahui, jadi mode Tolak tidak bisa dipastikan aman")
	}
	if !slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(ip) }) || allowed(g.AllowPath, ip) {
		return nil
	}
	if !g.ready() {
		return fmt.Errorf("IP Anda %s masuk daftar; tambahkan ke allowlist dulu", ip)
	}
	info := g.Lists.Lookup(ip.String())
	return fmt.Errorf("IP Anda %s (%s, AS%d) masuk daftar; tambahkan ke allowlist dulu", ip, info.CountryName, info.ASN)
}

func geoFile(ranges []netip.Prefix) []byte {
	var b strings.Builder
	for _, p := range ranges {
		b.WriteString(p.String() + "\n")
	}
	return []byte(b.String())
}

// writeList replaces the list in one rename, so HAProxy never reads half.
func writeList(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".geo-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Chmod(0o664), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// errApplied marks a failure after HAProxy already took the new rule.
var errApplied = errors.New("aturan sudah diterapkan")

// generate writes the rules of next into content.
func (g *GeoBlock) generate(content string, next GeoRules) (string, error) {
	rules := make([]haproxycfg.GeoRule, len(next.Rules))
	for i, rule := range next.Rules {
		rules[i] = rule.GeoRule
		if rule.Match == "list" {
			rules[i].File = g.listFile(next, rule.ID)
		}
	}
	return haproxycfg.SetGeoRules(content, publicFrontends(content), rules)
}

// commit writes the changed lists, applies updated and keeps next. lists maps
// path to new content; a failed apply puts every old file back and loads content
// again. The caller holds Service.mu.
func (g *GeoBlock) commit(r *http.Request, next GeoRules, lists map[string][]byte, content, updated, action, line string) error {
	old := map[string][]byte{}
	restore := func() error {
		if len(old) == 0 {
			return nil
		}
		for path, data := range old {
			if err := writeList(path, data); err != nil {
				return fmt.Errorf(" Daftar lama tidak bisa dikembalikan: %w", err)
			}
		}
		// The apply helper reloads on its own roll-back while the new lists are
		// still on disk, so the old config is applied once more after them.
		res, ok, fail := g.Service.apply(r, "geo.restore", "frontend", "previous geo lists loaded again", content)
		switch {
		case fail != nil && !fail.applied:
			return fmt.Errorf(" Daftar lama belum dimuat ulang: %s", fail.msg)
		case fail == nil && !ok:
			return fmt.Errorf(" Daftar lama belum dimuat ulang: %s", res.Message)
		}
		return nil
	}
	for path, data := range lists {
		before, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			before = []byte{}
		} else if err != nil {
			return fmt.Errorf("daftar lama tidak bisa dibaca: %w", err)
		}
		if err := writeList(path, data); err != nil {
			// Nothing was applied yet, so the files alone go back.
			for p, d := range old {
				err = errors.Join(err, writeList(p, d))
			}
			return fmt.Errorf("daftar tidak bisa ditulis: %w", err)
		}
		old[path] = before
	}

	keep := func() error {
		if err := g.keepRules(next); err != nil {
			return fmt.Errorf("aturan sudah diterapkan tetapi pilihan tidak tersimpan: %w", err)
		}
		return nil
	}
	if len(lists) == 0 && updated == content {
		u, _ := auth.UserFromContext(r.Context())
		if err := g.Service.Audit.Record(store.AuditEntry{UserEmail: u.Email, RemoteIP: clientIP(r), Action: action, Target: "frontend", Detail: line}); err != nil {
			return err
		}
		return keep()
	}
	res, ok, fail := g.Service.applyConfig(r, action, "frontend", line, updated)
	switch {
	case fail != nil && fail.applied:
		if err := keep(); err != nil {
			return err
		}
		return fmt.Errorf("%w, tetapi: %s", errApplied, fail.msg)
	case fail != nil:
		if err := restore(); err != nil {
			return errors.New(fail.msg + err.Error())
		}
		return errors.New(fail.msg)
	case !ok:
		if err := restore(); err != nil {
			return errors.New(res.Message + err.Error())
		}
		return errors.New(res.Message + " Tidak ada yang berubah.")
	}
	return keep()
}

func geoLine(s GeoRuleSetting) string {
	pools := "all"
	if len(s.Pools) > 0 {
		pools = strings.Join(s.Pools, ",")
	}
	return fmt.Sprintf("rule=%d action=%s match=%s countries=%s asns=%v pools=%s ranges=%d",
		s.ID, s.Action, s.Match, strings.Join(s.Countries, ","), s.ASNs, pools, s.Ranges)
}

// adoptLegacy copies the single list of the old setting to the first rule's own
// file, so the next config can name it without building it again.
func (g *GeoBlock) adoptLegacy(next *GeoRules, lists map[string][]byte) error {
	if !next.Legacy {
		return nil
	}
	data, err := os.ReadFile(g.ListPath)
	if errors.Is(err, fs.ErrNotExist) {
		data = []byte{}
	} else if err != nil {
		return fmt.Errorf("daftar lama tidak bisa dibaca: %w", err)
	}
	next.Legacy = false
	lists[g.listFile(*next, 1)] = data
	return nil
}

// Rebuild makes the lists again from the current database and reloads HAProxy
// when one changed. It never rewrites rules, so a config that was restored or
// edited by hand keeps what it does. Whatever goes wrong, every old list stays
// and the page says so.
func (g *GeoBlock) Rebuild() error {
	g.Service.mu.Lock()
	defer g.Service.mu.Unlock()
	all, err := g.rules()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(all.Rules, func(x GeoRuleSetting) bool { return x.Match == "list" }) {
		return nil
	}
	content, err := g.Service.Config.Active()
	if err != nil {
		return err
	}
	if haproxycfg.GeoMode(content) == "off" {
		return nil
	}
	next := all
	next.Rules = slices.Clone(all.Rules)
	lists, total := map[string][]byte{}, 0
	for i, rule := range next.Rules {
		if rule.Match != "list" {
			continue
		}
		ranges, err := g.build(rule, geoLimit-total)
		if err != nil {
			all.Error = fmt.Sprintf("aturan #%d: %s", rule.ID, err)
			return errors.Join(err, g.keepRules(all))
		}
		total += len(ranges)
		next.Rules[i].Ranges = len(ranges)
		path, data := g.listFile(all, rule.ID), geoFile(ranges)
		if old, err := os.ReadFile(path); err != nil || !bytes.Equal(old, data) {
			lists[path] = data
		}
	}
	next.Error = ""
	if len(lists) == 0 {
		if all.Error == "" {
			return nil
		}
		return g.keepRules(next)
	}
	next.BuiltAt = g.now()
	r, err := http.NewRequest(http.MethodPost, "/api/geo", nil)
	if err != nil {
		return err
	}
	r = r.WithContext(auth.WithUser(r.Context(), store.User{Email: "system"}, store.Session{}))
	// shortcut: a list HAProxy refuses is tried again every hour, back off if
	// that ever shows up in the logs.
	if err := g.commit(r, next, lists, content, content, "geo.block", fmt.Sprintf("rebuilt %d lists, ranges=%d", len(lists), total)); err != nil && !errors.Is(err, errApplied) {
		all.Error = err.Error()
		return errors.Join(err, g.keepRules(all))
	}
	return nil
}

// Run rebuilds every interval until ctx ends.
func (g *GeoBlock) Run(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := g.Rebuild(); err != nil {
				log.Printf("geo block: %v", err)
			}
		}
	}
}

// save adds the chosen rule, or replaces the one with its number. The caller
// holds Service.mu.
func (g *GeoBlock) save(r *http.Request, rule GeoRuleSetting) (GeoRuleSetting, error) {
	all, err := g.rules()
	if err != nil {
		return rule, err
	}
	next := all
	next.Rules = slices.Clone(all.Rules)
	at := slices.IndexFunc(next.Rules, func(x GeoRuleSetting) bool { return x.ID == rule.ID })
	action := "geo.rule.edit"
	switch {
	case rule.ID != 0 && at < 0:
		return rule, errors.New("aturan tidak ditemukan, mungkin sudah dihapus")
	case at < 0 && len(next.Rules) >= geoMaxRules:
		return rule, fmt.Errorf("paling banyak %d aturan", geoMaxRules)
	case at < 0:
		action = "geo.rule.add"
		rule.ID, at = next.NextID, len(next.Rules)
		next.NextID++
		next.Rules = append(next.Rules, rule)
	}
	content, err := g.Service.Config.Active()
	if err != nil {
		return rule, fmt.Errorf("konfigurasi aktif tidak bisa dibaca: %w", err)
	}
	eligible := haproxycfg.GeoPools(content, publicFrontends(content))
	for _, pool := range rule.Pools {
		if !slices.Contains(eligible, pool) {
			return rule, fmt.Errorf("pool %q tidak bisa diberi aturan", pool)
		}
	}
	lists := map[string][]byte{}
	if err := g.adoptLegacy(&next, lists); err != nil {
		return rule, err
	}
	if rule.Match == "list" {
		others := 0
		for i, x := range next.Rules {
			if i != at {
				others += x.Ranges
			}
		}
		ranges, err := g.build(rule, max(0, geoLimit-others))
		if err == nil && rule.Action == "deny" {
			err = g.selfBlock(r, ranges)
		}
		if err != nil {
			return rule, err
		}
		rule.Ranges, next.BuiltAt = len(ranges), g.now()
		lists[g.listFile(next, rule.ID)] = geoFile(ranges)
	}
	next.Rules[at], next.Error = rule, ""
	updated, err := g.generate(content, next)
	if err != nil {
		return rule, err
	}
	if len(haproxycfg.GeoApplied(updated)[rule.ID]) == 0 {
		return rule, errors.New("tidak ada frontend HTTP publik yang bisa diberi aturan")
	}
	return rule, g.commit(r, next, lists, content, updated, action, geoLine(rule))
}

// remove deletes a rule. It builds no list, so it works without the database.
// The rule's list file stays: a config snapshot may still name it.
func (g *GeoBlock) remove(r *http.Request, id int) error {
	all, err := g.rules()
	if err != nil {
		return err
	}
	at := slices.IndexFunc(all.Rules, func(x GeoRuleSetting) bool { return x.ID == id })
	if at < 0 {
		return errors.New("aturan tidak ditemukan, mungkin sudah dihapus")
	}
	content, err := g.Service.Config.Active()
	if err != nil {
		return fmt.Errorf("konfigurasi aktif tidak bisa dibaca: %w", err)
	}
	next := all
	next.Rules = slices.Delete(slices.Clone(all.Rules), at, at+1)
	lists := map[string][]byte{}
	if err := g.adoptLegacy(&next, lists); err != nil {
		return err
	}
	updated, err := g.generate(content, next)
	if err != nil {
		return err
	}
	return g.commit(r, next, lists, content, updated, "geo.rule.delete", geoLine(all.Rules[at]))
}

// sync writes the stored rules into the config again, after a restore or a hand
// edit. It can switch a deny back on, so every deny list is checked against the
// admin's address first. The caller holds Service.mu.
func (g *GeoBlock) sync(r *http.Request) error {
	all, err := g.rules()
	if err != nil {
		return err
	}
	content, err := g.Service.Config.Active()
	if err != nil {
		return fmt.Errorf("konfigurasi aktif tidak bisa dibaca: %w", err)
	}
	next, lists := all, map[string][]byte{}
	if err := g.adoptLegacy(&next, lists); err != nil {
		return err
	}
	for _, rule := range all.Rules {
		if rule.Action != "deny" {
			continue
		}
		raw, err := os.ReadFile(g.listFile(all, rule.ID))
		if err != nil {
			return fmt.Errorf("daftar aturan #%d tidak bisa dibaca: %w", rule.ID, err)
		}
		var ranges []netip.Prefix
		for _, line := range strings.Fields(string(raw)) {
			if p, err := netip.ParsePrefix(line); err == nil {
				ranges = append(ranges, p)
			}
		}
		if err := g.selfBlock(r, ranges); err != nil {
			return fmt.Errorf("aturan #%d: %w", rule.ID, err)
		}
	}
	updated, err := g.generate(content, next)
	if err != nil {
		return err
	}
	return g.commit(r, next, lists, content, updated, "geo.rule.sync", fmt.Sprintf("config rewritten from %d rules", len(next.Rules)))
}

// Sync serves POST /api/geo/sync.
func (g *GeoBlock) Sync(w http.ResponseWriter, r *http.Request) {
	g.Service.mu.Lock()
	defer g.Service.mu.Unlock()
	if err := g.sync(r); err != nil {
		redirectPolicy(w, r, "Gagal: "+err.Error())
		return
	}
	redirectPolicy(w, r, "Konfigurasi disamakan dengan aturan.")
}

// Save serves POST /api/geo.
func (g *GeoBlock) Save(w http.ResponseWriter, r *http.Request) {
	choice, err := geoChoice(r)
	var rule GeoRuleSetting
	if err == nil {
		g.Service.mu.Lock()
		defer g.Service.mu.Unlock()
		rule, err = g.save(r, choice.GeoRuleSetting)
	}
	if err != nil {
		// Keep the choice in the form; picking countries again is tedious.
		if raw, marshalErr := json.Marshal(choice); marshalErr == nil && len(raw) < 3000 {
			http.SetCookie(w, &http.Cookie{
				Name: geoDraft, Value: url.QueryEscape(string(raw)), Path: "/security/geo",
				MaxAge: 60, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
			})
		}
		redirectPolicy(w, r, "Gagal: "+err.Error())
		return
	}
	switch {
	case rule.Match == "rest":
		redirectPolicy(w, r, "Aturan disimpan. Mencatat semua permintaan.")
	case rule.Action == "log":
		redirectPolicy(w, r, fmt.Sprintf("Aturan disimpan. Mencatat %d rentang IP, belum ada yang ditolak.", rule.Ranges))
	default:
		redirectPolicy(w, r, fmt.Sprintf("Aturan disimpan. Menolak %d rentang IP.", rule.Ranges))
	}
}

// Delete serves POST /api/geo/delete.
func (g *GeoBlock) Delete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.FormValue("id"))
	if err != nil {
		redirectPolicy(w, r, "Gagal: aturan tidak ditemukan")
		return
	}
	g.Service.mu.Lock()
	defer g.Service.mu.Unlock()
	if err := g.remove(r, id); err != nil {
		redirectPolicy(w, r, "Gagal: "+err.Error())
		return
	}
	redirectPolicy(w, r, "Aturan dihapus.")
}
