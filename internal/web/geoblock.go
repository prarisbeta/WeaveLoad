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

const (
	// shortcut: a million ranges costs HAProxy about 200 MB, more than that
	// needs a server sized for it.
	geoLimit      = 1000000
	geoDraft      = "geo_draft" // cookie holding a choice that was refused
	geoSettingKey = "geo_block"
)

// GeoBlockSetting is what the admin chose and what was last built from it.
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

func (g *GeoBlock) setting() GeoBlockSetting {
	s := GeoBlockSetting{Mode: "off"}
	if g.Settings != nil {
		if raw, err := g.Settings.GetSetting(geoSettingKey); err == nil {
			_ = json.Unmarshal([]byte(raw), &s)
		}
	}
	return s
}

func (g *GeoBlock) keep(s GeoBlockSetting) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return g.Settings.SetSetting(geoSettingKey, string(raw))
}

type geoCountry struct {
	Code, Name string
	Chosen     bool
}

type geoView struct {
	Chrome
	Notice    string
	Setting   GeoBlockSetting
	Form      GeoBlockSetting // what the form shows
	Mode      string          // what the active config does
	Ready     bool
	CanSave   bool
	MarksOff  bool
	Countries []geoCountry
	ASNs      string
	// The saved choice by name: what is in force when Mode is not off.
	SavedCountries, SavedNetworks []string
	BuiltAt                       string
	Database                      string
}

// View is the data of the page.
func (g *GeoBlock) View(r *http.Request, c Chrome, notice string) *geoView {
	v := &geoView{
		Chrome: c, Notice: notice, Setting: g.setting(), Mode: "off", Ready: g.ready(),
		CanSave: c.User.Role.Can(store.CapManageConfig), MarksOff: true,
	}
	if content, err := g.Service.Config.Active(); err == nil {
		v.Mode, v.MarksOff = haproxycfg.GeoMode(content), !haproxycfg.HasLayerMarks(content)
	}
	v.Form = v.Setting
	if cookie, err := r.Cookie(geoDraft); err == nil {
		var draft GeoBlockSetting
		if raw, err := url.QueryUnescape(cookie.Value); err == nil && json.Unmarshal([]byte(raw), &draft) == nil {
			v.Form = draft
		}
	}
	for _, country := range isoCountries {
		v.Countries = append(v.Countries, geoCountry{country.Code, country.Name, slices.Contains(v.Form.Countries, country.Code)})
	}
	for _, country := range isoCountries {
		if slices.Contains(v.Setting.Countries, country.Code) {
			v.SavedCountries = append(v.SavedCountries, country.Name+" ("+country.Code+")")
		}
	}
	// Chosen ones first, so the choice is visible without scrolling the list.
	slices.SortStableFunc(v.Countries, func(a, b geoCountry) int {
		switch {
		case a.Chosen == b.Chosen:
			return 0
		case a.Chosen:
			return -1
		}
		return 1
	})
	v.SavedNetworks = asNames(v.Setting.ASNs)
	v.ASNs = strings.Join(asNames(v.Form.ASNs), "\n")
	if !v.Setting.BuiltAt.IsZero() {
		v.BuiltAt = v.Setting.BuiltAt.Format("02 Jan 2006 15:04")
	}
	if v.Ready {
		if built := g.Lists.Built(); !built.IsZero() {
			v.Database = built.Format("02 Jan 2006")
		}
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

// geoChoice reads the form.
func geoChoice(r *http.Request) (GeoBlockSetting, error) {
	if err := r.ParseForm(); err != nil {
		return GeoBlockSetting{}, errors.New("formulir tidak bisa dibaca")
	}
	s := GeoBlockSetting{Mode: r.PostForm.Get("mode")}
	if s.Mode != "off" && s.Mode != "log" && s.Mode != "deny" {
		return s, errors.New("mode tidak dikenal")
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
func (g *GeoBlock) build(s GeoBlockSetting) ([]netip.Prefix, error) {
	if !g.ready() {
		return nil, errors.New("database GeoIP belum dimuat, setel KONSOLGW_GEOIP=dbip")
	}
	if len(s.Countries) == 0 && len(s.ASNs) == 0 {
		return nil, errors.New("pilih minimal satu negara atau ASN")
	}
	ranges, err := g.Lists.Prefixes(s.Countries, s.ASNs, geoLimit)
	switch {
	case errors.Is(err, geoip.ErrTooManyPrefixes):
		return nil, errors.New("pilihan menghasilkan lebih dari 1.000.000 rentang IP")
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

// install writes the list (nil ranges leave it alone) and applies the config
// with the block in the given mode. On failure the old list comes back.
// The caller holds Service.mu.
func (g *GeoBlock) install(r *http.Request, mode, line string, ranges []netip.Prefix) error {
	content, err := g.Service.Config.Active()
	if err != nil {
		return fmt.Errorf("konfigurasi aktif tidak bisa dibaca: %w", err)
	}
	names := publicFrontends(content)
	if len(names) == 0 && mode != "off" {
		return errors.New("tidak ada frontend publik di konfigurasi")
	}
	updated, err := haproxycfg.SetGeoBlock(content, names, mode)
	if err != nil {
		return err
	}
	if haproxycfg.GeoMode(updated) != mode {
		return errors.New("tidak ada frontend HTTP publik yang bisa diberi aturan")
	}

	restore := func() error { return nil }
	if ranges != nil {
		old, err := os.ReadFile(g.ListPath)
		if errors.Is(err, fs.ErrNotExist) {
			old = []byte{}
		} else if err != nil {
			return fmt.Errorf("daftar lama tidak bisa dibaca: %w", err)
		}
		if err := writeList(g.ListPath, geoFile(ranges)); err != nil {
			return fmt.Errorf("daftar tidak bisa ditulis: %w", err)
		}
		// The apply helper reloads on its own roll-back while the new list is
		// still on disk, so the old config is applied once more after it.
		restore = func() error {
			if err := writeList(g.ListPath, old); err != nil {
				return fmt.Errorf(" Daftar lama tidak bisa dikembalikan: %w", err)
			}
			res, ok, fail := g.Service.apply(r, "geo.restore", "frontend", "previous geo list loaded again", content)
			switch {
			case fail != nil && !fail.applied:
				return fmt.Errorf(" Daftar lama belum dimuat ulang: %s", fail.msg)
			case fail == nil && !ok:
				return fmt.Errorf(" Daftar lama belum dimuat ulang: %s", res.Message)
			}
			return nil
		}
	}

	if ranges == nil && updated == content {
		u, _ := auth.UserFromContext(r.Context())
		return g.Service.Audit.Record(store.AuditEntry{UserEmail: u.Email, RemoteIP: clientIP(r), Action: "geo.block", Target: "frontend", Detail: line})
	}
	res, ok, fail := g.Service.applyConfig(r, "geo.block", "frontend", line, updated)
	switch {
	case fail != nil && fail.applied:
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
	return nil
}

func geoLine(s GeoBlockSetting) string {
	return fmt.Sprintf("geo mode=%s countries=%s asns=%v ranges=%d", s.Mode, strings.Join(s.Countries, ","), s.ASNs, s.Ranges)
}

// Rebuild makes the list again from the current database and reloads HAProxy
// when it changed. Whatever goes wrong, the old list stays and the page says so.
func (g *GeoBlock) Rebuild() error {
	g.Service.mu.Lock()
	defer g.Service.mu.Unlock()
	s := g.setting()
	if s.Mode == "off" {
		return nil
	}
	content, err := g.Service.Config.Active()
	if err != nil {
		return err
	}
	// The config says what runs: it may have been restored or edited by hand,
	// and a rebuild must never turn a log mode back into refusing.
	mode := haproxycfg.GeoMode(content)
	if mode == "off" {
		return nil
	}
	failed := func(err error) error {
		s.Error = err.Error()
		return errors.Join(err, g.keep(s))
	}
	ranges, err := g.build(s)
	if err != nil {
		return failed(err)
	}
	if old, err := os.ReadFile(g.ListPath); err == nil && bytes.Equal(old, geoFile(ranges)) {
		if s.Error == "" && s.Mode == mode {
			return nil
		}
		s.Mode, s.Error = mode, ""
		return g.keep(s)
	}
	r, err := http.NewRequest(http.MethodPost, "/api/geo", nil)
	if err != nil {
		return err
	}
	r = r.WithContext(auth.WithUser(r.Context(), store.User{Email: "system"}, store.Session{}))
	next := s
	next.Mode, next.Ranges, next.BuiltAt, next.Error = mode, len(ranges), g.now(), ""
	// shortcut: a list HAProxy refuses is tried again every hour, back off if
	// that ever shows up in the logs.
	if err := g.install(r, mode, geoLine(next), ranges); err != nil && !errors.Is(err, errApplied) {
		return failed(err)
	}
	return g.keep(next)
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

// Save serves POST /api/geo.
func (g *GeoBlock) Save(w http.ResponseWriter, r *http.Request) {
	var s GeoBlockSetting
	fail := func(err error) {
		// Keep the choice in the form; picking countries again is tedious.
		if raw, marshalErr := json.Marshal(s); marshalErr == nil && len(raw) < 3000 {
			http.SetCookie(w, &http.Cookie{
				Name: geoDraft, Value: url.QueryEscape(string(raw)), Path: "/security/geo",
				MaxAge: 60, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
			})
		}
		redirectPolicy(w, r, "Gagal: "+err.Error())
	}
	s, err := geoChoice(r)
	if err != nil {
		fail(err)
		return
	}
	g.Service.mu.Lock()
	defer g.Service.mu.Unlock()

	var ranges []netip.Prefix
	if s.Mode != "off" {
		if ranges, err = g.build(s); err == nil && s.Mode == "deny" {
			err = g.selfBlock(r, ranges)
		}
		if err != nil {
			fail(err)
			return
		}
		s.Ranges, s.BuiltAt = len(ranges), g.now()
	}
	installed := g.install(r, s.Mode, geoLine(s), ranges)
	if installed != nil && !errors.Is(installed, errApplied) {
		fail(installed)
		return
	}
	if err := g.keep(s); err != nil {
		fail(fmt.Errorf("aturan sudah diterapkan tetapi pilihan tidak tersimpan: %w", err))
		return
	}
	if installed != nil {
		fail(installed)
		return
	}
	switch s.Mode {
	case "off":
		redirectPolicy(w, r, "Blokir negara dan jaringan dimatikan.")
	case "log":
		redirectPolicy(w, r, fmt.Sprintf("Mode catat aktif untuk %d rentang IP. Belum ada yang ditolak.", s.Ranges))
	default:
		redirectPolicy(w, r, fmt.Sprintf("Menolak %d rentang IP.", s.Ranges))
	}
}
