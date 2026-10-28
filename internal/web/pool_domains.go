package web

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/certs"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

const (
	defaultHTTPMap  = "/etc/haproxy/maps/hosts_http.map"
	defaultHTTPSMap = "/etc/haproxy/maps/hosts_https.map"
)

// poolBase strips the http_/https_ prefix, which pairs the port 80 and port
// 443 backends of one site ("https_cz_palapacloud" and "http_cz_palapacloud").
func poolBase(name string) string {
	if strings.HasPrefix(name, "https_") {
		return strings.TrimPrefix(name, "https_")
	}
	return strings.TrimPrefix(name, "http_")
}

func (s *PoolService) mapPaths() (httpPath, httpsPath string) {
	httpPath, httpsPath = s.HTTPMap, s.HTTPSMap
	if httpPath == "" {
		httpPath = defaultHTTPMap
	}
	if httpsPath == "" {
		httpsPath = defaultHTTPSMap
	}
	return httpPath, httpsPath
}

// domainTargets names the pool each host routing map sends a domain of pool
// to: the pool itself in its own family and the twin in the other, when the
// config has one. A pool without the http_/https_ prefix serves both maps.
func domainTargets(cfg haproxycfg.Config, pool string) (httpPool, httpsPool string) {
	has := func(n string) bool { _, ok := cfg.Pool(n); return ok }
	base := poolBase(pool)
	switch {
	case strings.HasPrefix(pool, "https_"):
		httpsPool = pool
		if has("http_" + base) {
			httpPool = "http_" + base
		}
	case strings.HasPrefix(pool, "http_"):
		httpPool = pool
		if has("https_" + base) {
			httpsPool = "https_" + base
		}
	default:
		httpPool, httpsPool = pool, pool
	}
	return httpPool, httpsPool
}

// poolDomainsFromMaps lists the domains the routing maps send to the pool or
// its twin, sorted.
func (s *PoolService) poolDomainsFromMaps(pool string) ([]string, error) {
	httpPath, httpsPath := s.mapPaths()
	seen := map[string]bool{}
	for _, path := range []string{httpsPath, httpPath} {
		entries, err := readMapFile(path, true)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if poolBase(e.Value) == poolBase(pool) {
				seen[e.Key] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out, nil
}

// domainsByBase maps each site to its domains, for the pool list.
func (s *PoolService) domainsByBase() map[string][]string {
	httpPath, httpsPath := s.mapPaths()
	seen := map[string]map[string]bool{}
	for _, path := range []string{httpsPath, httpPath} {
		entries, err := readMapFile(path, true)
		if err != nil {
			continue
		}
		for _, e := range entries {
			b := poolBase(e.Value)
			if seen[b] == nil {
				seen[b] = map[string]bool{}
			}
			seen[b][e.Key] = true
		}
	}
	out := map[string][]string{}
	for b, set := range seen {
		for d := range set {
			out[b] = append(out[b], d)
		}
		sort.Strings(out[b])
	}
	return out
}

// mapOp is one change to a host routing map.
type mapOp struct {
	Path   string
	Label  string
	Key    string
	Value  string
	Delete bool
}

func (o mapOp) String() string {
	if o.Delete {
		return fmt.Sprintf("%s: hapus %s", o.Label, o.Key)
	}
	return fmt.Sprintf("%s: arahkan %s ke %s", o.Label, o.Key, o.Value)
}

// domainPlan is everything one domain change would do, computed from the
// form and the current files. Preview shows it and Apply recomputes it, so a
// forged confirm form cannot do more than the same plan from the same input.
type domainPlan struct {
	Pool, Op, Old, New string
	MapOps             []mapOp
	Updated            string
	Changes            []haproxycfg.DomainChange
	Warnings           []string
	Err                string
}

func (p domainPlan) ConfigChanged() bool { return len(p.Changes) > 0 }

// Summary is the one-line description used in the audit log.
func (p domainPlan) Summary() string {
	switch p.Op {
	case "add":
		return "tambah domain " + p.New
	case "remove":
		return "hapus domain " + p.Old
	}
	return "ganti domain " + p.Old + " menjadi " + p.New
}

func normaliseHost(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// certCovers reports whether a certificate names host, directly or through a
// single-label wildcard ("*.cni.net.id" covers "a.cni.net.id", not "a.b.cni.net.id").
func certCovers(info certs.Info, host string) bool {
	names := append([]string{info.CommonName}, info.DNSNames...)
	for _, n := range names {
		n = strings.ToLower(n)
		if n == host {
			return true
		}
		if strings.HasPrefix(n, "*.") {
			if dot := strings.Index(host, "."); dot > 0 && host[dot:] == n[1:] {
				return true
			}
		}
	}
	return false
}

func (s *PoolService) certNote(host string) string {
	if s.Certs == nil {
		return "Pastikan sertifikat SSL mencakup " + host + " (lihat menu Sertifikat)."
	}
	list, err := s.Certs.List()
	if err != nil {
		return "Pastikan sertifikat SSL mencakup " + host + " (daftar sertifikat tidak bisa dibaca)."
	}
	for _, c := range list {
		if !c.IsCA && certCovers(c, host) {
			return "Sertifikat untuk " + host + " ditemukan: " + c.FileName + "."
		}
	}
	return "PERHATIAN: tidak ada sertifikat di server yang mencakup " + host + ". Pengunjung akan melihat peringatan keamanan sampai sertifikat yang sesuai dipasang (menu Sertifikat)."
}

// planDomain turns a form into a plan, or into a plan whose Err says why not.
func (s *PoolService) planDomain(pool string, form func(string) string) domainPlan {
	p := domainPlan{Pool: pool, Op: strings.TrimSpace(form("op")), Old: normaliseHost(form("old")), New: normaliseHost(form("new"))}
	fail := func(format string, a ...any) domainPlan { p.Err = fmt.Sprintf(format, a...); return p }

	content, err := s.Config.Active()
	if err != nil {
		return fail("Konfigurasi tidak bisa dibaca: %v", err)
	}
	cfg := haproxycfg.Parse(content)
	if _, ok := cfg.Pool(pool); !ok {
		return fail("Kelompok server %q tidak ditemukan.", pool)
	}
	if s.Maps == nil {
		return fail("Pengelolaan domain belum tersedia di server ini (socket HAProxy tidak terhubung).")
	}
	switch p.Op {
	case "add", "rename", "remove":
	default:
		return fail("Pilih salah satu: tambah, ganti nama, atau hapus domain.")
	}

	httpPath, httpsPath := s.mapPaths()
	httpPool, httpsPool := domainTargets(cfg, pool)
	targets := []struct {
		path, label, target string
	}{{httpsPath, "Daftar HTTPS", httpsPool}, {httpPath, "Daftar HTTP", httpPool}}

	existing := map[string]map[string]string{} // path -> host -> pool
	for _, t := range targets {
		entries, err := readMapFile(t.path, true)
		if err != nil {
			return fail("Daftar domain tidak bisa dibaca: %v", err)
		}
		existing[t.path] = map[string]string{}
		for _, e := range entries {
			existing[t.path][e.Key] = e.Value
		}
	}
	mine := func(path, host string) bool {
		v, ok := existing[path][host]
		return ok && poolBase(v) == poolBase(pool)
	}
	owned, _ := s.poolDomainsFromMaps(pool)
	isOwned := func(h string) bool {
		for _, d := range owned {
			if d == h {
				return true
			}
		}
		return false
	}

	if p.Op != "add" && !isOwned(p.Old) {
		return fail("Domain %q tidak terdaftar di kelompok %s.", p.Old, pool)
	}
	if p.Op != "remove" {
		if !haproxycfg.ValidDomain(p.New) {
			return fail("%q bukan nama domain yang valid. Contoh yang benar: situs-baru.contoh.id (huruf kecil, angka, tanda hubung, dipisah titik).", p.New)
		}
		if p.Op == "rename" && p.New == p.Old {
			return fail("Nama baru sama dengan nama lama.")
		}
		for _, t := range targets {
			if v, ok := existing[t.path][p.New]; ok {
				if poolBase(v) == poolBase(pool) {
					return fail("%s sudah terdaftar di kelompok ini.", p.New)
				}
				return fail("%s sudah dipakai kelompok %s. Hapus dulu dari sana bila memang ingin dipindahkan.", p.New, v)
			}
		}
	}

	for _, t := range targets {
		if t.target == "" {
			continue
		}
		if p.Op == "remove" || p.Op == "rename" {
			if mine(t.path, p.Old) {
				p.MapOps = append(p.MapOps, mapOp{Path: t.path, Label: t.label, Key: p.Old, Delete: true})
			}
		}
		if p.Op == "add" || p.Op == "rename" {
			p.MapOps = append(p.MapOps, mapOp{Path: t.path, Label: t.label, Key: p.New, Value: t.target})
		}
	}

	p.Updated = content
	if p.Op == "rename" {
		done := map[string]bool{}
		for _, name := range []string{httpsPool, httpPool} {
			if name == "" || done[name] {
				continue
			}
			done[name] = true
			if _, ok := cfg.Pool(name); !ok {
				continue
			}
			next, changes, err := haproxycfg.SetPoolDomain(p.Updated, name, p.Old, p.New)
			if err != nil {
				return fail("%v", err)
			}
			p.Updated = next
			p.Changes = append(p.Changes, changes...)
		}
	}

	switch p.Op {
	case "add", "rename":
		p.Warnings = append(p.Warnings,
			"Server tujuan harus mau melayani nama "+p.New+" (pengaturan virtual host atau aplikasinya). Kalau belum, pengunjung akan melihat halaman salah atau error.",
			s.certNote(p.New),
			"DNS "+p.New+" harus menunjuk ke alamat server ini. Tanpa itu pengunjung tidak akan sampai.")
	}
	if p.Op == "rename" && p.ConfigChanged() {
		p.Warnings = append(p.Warnings, "Pemeriksaan kesehatan server (health check) ikut memakai nama baru. Bila server belum mengenalnya, server akan tampil BERMASALAH.")
	}
	if p.Op == "remove" {
		p.Warnings = append(p.Warnings, "Setelah dihapus, pengunjung yang membuka "+p.Old+" tidak lagi diarahkan ke kelompok ini.")
		if len(owned) == 1 {
			p.Warnings = append(p.Warnings, "Ini domain terakhir kelompok ini. Kelompok tidak akan menerima trafik dari nama apa pun.")
		}
	}
	if view, ok := s.poolDownMembers(cfg, pool); ok && len(view) > 0 {
		p.Warnings = append(p.Warnings, "Server yang saat ini bermasalah di kelompok ini: "+strings.Join(view, ", ")+". Ganti domain tidak memperbaikinya; periksa atau ganti servernya di bagian Anggota.")
	}
	return p
}

// poolDownMembers names the members the live stats report as not UP.
func (s *PoolService) poolDownMembers(cfg haproxycfg.Config, pool string) ([]string, bool) {
	_, snap, _, err := s.load()
	if err != nil {
		return nil, false
	}
	p, ok := cfg.Pool(pool)
	if !ok {
		return nil, false
	}
	pv := joinPool(p, snap)
	var out []string
	for _, m := range pv.Members {
		if m.HasLive && !m.Live.Up() && !m.Disabled {
			out = append(out, m.Name)
		}
	}
	return out, true
}

type poolDomainsData struct {
	Pool      string
	Domains   []string
	CanAdmin  bool
	CSRFToken string
	Error     string
}

// PoolDomainsFragment is the "Domain" panel of a pool page, reloaded after
// every domain change.
type PoolDomainsFragment struct{ *PoolService }

func (h *PoolDomainsFragment) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	pool := r.PathValue("name")
	data := poolDomainsData{Pool: pool, CanAdmin: userIsAdmin(r)}
	sess, _ := auth.SessionFromContext(r.Context())
	data.CSRFToken = sess.CSRFToken
	doms, err := h.poolDomainsFromMaps(pool)
	if err != nil {
		data.Error = "Daftar domain tidak bisa dibaca: " + err.Error()
	}
	data.Domains = doms
	renderTemplate(w, h.Templates, "pool_domains.html", data)
}

type poolDomainPreviewData struct {
	Plan       domainPlan
	Validation poolResult
	CSRFToken  string
}

// PoolDomainPreview shows what a domain change would do, and checks the
// resulting config with haproxy -c, without changing anything.
type PoolDomainPreview struct{ *PoolService }

func (h *PoolDomainPreview) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	plan := h.planDomain(r.PathValue("name"), r.FormValue)
	sess, _ := auth.SessionFromContext(r.Context())
	data := poolDomainPreviewData{Plan: plan, CSRFToken: sess.CSRFToken}
	if plan.Err == "" && plan.ConfigChanged() {
		v, err := h.Config.Validate(plan.Updated)
		if err != nil {
			http.Error(w, "Validator tidak bisa dijalankan: "+err.Error(), http.StatusInternalServerError)
			return
		}
		data.Validation = poolResult{OK: v.OK, Output: v.Output}
	} else {
		data.Validation = poolResult{OK: true}
	}
	renderTemplate(w, h.Templates, "pool_domain_preview.html", data)
}

// PoolDomainApply performs the change: the config first, through the normal
// validate, apply and roll-back pipeline, and the routing maps only after the
// config took effect. A config that fails leaves the maps as they were.
type PoolDomainApply struct{ *PoolService }

func (h *PoolDomainApply) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	pool := r.PathValue("name")

	h.mu.Lock()
	defer h.mu.Unlock()

	plan := h.planDomain(pool, r.FormValue)
	if plan.Err != "" {
		renderTemplate(w, h.Templates, "pool_result.html", poolResult{Message: plan.Err})
		return
	}

	if plan.ConfigChanged() {
		res, ok, fail := h.applyConfig(r, "pool.domain", pool, plan.Summary(), plan.Updated)
		if fail != nil {
			http.Error(w, fail.msg, fail.code)
			return
		}
		if !ok {
			renderTemplate(w, h.Templates, "pool_result.html", res)
			return
		}
	}

	u, _ := auth.UserFromContext(r.Context())
	audit := func(detail string) {
		_ = h.Audit.Record(store.AuditEntry{UserEmail: u.Email, RemoteIP: clientIP(r), Action: "pool.domain.map", Target: pool, Detail: detail})
	}
	var failed []string
	for _, op := range plan.MapOps {
		if err := h.applyMapOp(op); err != nil {
			failed = append(failed, op.String()+" ("+err.Error()+")")
			audit("FAILED " + op.String() + ": " + err.Error())
			continue
		}
		audit(op.String())
	}
	if len(failed) > 0 {
		renderTemplate(w, h.Templates, "pool_result.html", poolResult{
			Message: "Sebagian perubahan gagal: " + strings.Join(failed, "; ") + ". Konfigurasi HAProxy sudah diterapkan. Perbaiki sisanya lewat menu Akses & Rute, atau ulangi perubahan ini.",
		})
		return
	}
	w.Header().Set("HX-Trigger", "domainChanged")
	renderTemplate(w, h.Templates, "pool_result.html", poolResult{OK: true, Message: "Selesai: " + plan.Summary() + ". HAProxy sudah memuatnya."})
}

// applyMapOp changes one routing map at runtime first, so it takes effect at
// once, then in its file, so it survives the next reload.
func (s *PoolService) applyMapOp(op mapOp) error {
	if op.Delete {
		if err := s.Maps.DelMapEntry(op.Path, op.Key); err != nil && !mapEntryMissing(err) {
			return err
		}
		return removeLine(op.Path, op.Key, true)
	}
	if err := s.Maps.AddMapEntry(op.Path, op.Key, op.Value); err != nil {
		if err2 := s.Maps.SetMapEntry(op.Path, op.Key, op.Value); err2 != nil {
			return err
		}
	}
	return appendLine(op.Path, op.Key+" "+op.Value)
}

func mapEntryMissing(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "not found") || strings.Contains(m, "no such") || strings.Contains(m, "unknown key")
}
