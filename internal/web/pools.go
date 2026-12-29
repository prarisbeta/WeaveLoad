package web

import (
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/runtime"
	"haproxy-gui/internal/stats"
	"haproxy-gui/internal/store"
)

// ServerStateSetter is the subset of runtime.Client used to change server states.
type ServerStateSetter interface {
	SetServerState(backend, server string, state runtime.ServerState) error
}

// PoolService holds what every pool/node page and action needs. One shared
// instance is wired into all the handlers below so its mutex serialises
// every read-modify-apply cycle on haproxy.cfg made through this page.
type PoolService struct {
	Config    ConfigStore
	Stats     StatsSource
	Runtime   ServerStateSetter
	Audit     AuditRecorder
	Templates *template.Template

	// Maps, HTTPMap and HTTPSMap let the Domain panel keep the host routing
	// maps in step with the config (empty paths mean the usual files under
	// /etc/haproxy/maps). Certs, when set, lets the panel warn about a domain
	// no installed certificate covers. All optional; without Maps the panel
	// reports that domain changes are unavailable.
	Maps     MapRuntime
	HTTPMap  string
	HTTPSMap string
	Certs    CertLister

	mu sync.Mutex
}

// memberView joins one config server line with its live runtime state.
type memberView struct {
	haproxycfg.Member
	Live    stats.Server
	HasLive bool
}

// poolView is one pool as the list and detail pages render it.
type poolView struct {
	haproxycfg.Pool
	LiveStatus string
	Members    []memberView
	Up         int
	Down       int
	Sessions   int
	Domains    []string // host names routed to this pool (see pool_domains.go)
}

// poolsSummary is the headline count row on the pools list.
type poolsSummary struct {
	Total       int
	Active      int // not disabled in config
	Disabled    int
	Unhealthy   int // member servers reported down, summed over pools
	RateLimited int // pools with a rate limit configured
}

func summarizePools(pools []poolView) poolsSummary {
	s := poolsSummary{Total: len(pools)}
	for _, p := range pools {
		if p.Disabled {
			s.Disabled++
		} else {
			s.Active++
		}
		s.Unhealthy += p.Down
		if p.RateLimit != nil {
			s.RateLimited++
		}
	}
	return s
}

// load reads the active config and live stats and joins them. A stats
// failure is not fatal — the pages still render from config alone, with
// the error shown — because the config file is the source of truth here.
func (s *PoolService) load() (haproxycfg.Config, stats.Snapshot, string, error) {
	content, err := s.Config.Active()
	if err != nil {
		return haproxycfg.Config{}, stats.Snapshot{}, "", err
	}
	cfg := haproxycfg.Parse(content)

	var snap stats.Snapshot
	statsErr := ""
	if raw, err := s.Stats.ShowStat(); err != nil {
		statsErr = "Status live tidak tersedia: " + err.Error()
	} else if snap, err = stats.Parse(raw); err != nil {
		statsErr = "Status live tidak bisa dibaca: " + err.Error()
	}
	return cfg, snap, statsErr, nil
}

func joinPool(p haproxycfg.Pool, snap stats.Snapshot) poolView {
	v := poolView{Pool: p}
	live, hasLive := snap.Backend(p.Name)
	v.LiveStatus = live.Status
	for _, m := range p.Members {
		mv := memberView{Member: m}
		for _, srv := range live.Servers {
			if srv.Name == m.Name {
				mv.Live, mv.HasLive = srv, hasLive
				break
			}
		}
		if mv.HasLive {
			v.Sessions += mv.Live.Sessions
			if mv.Live.Up() {
				v.Up++
			} else if mv.Live.Down() {
				v.Down++
			}
		}
		v.Members = append(v.Members, mv)
	}
	return v
}

// stateWarning is true when the active config would lose servers switched off
// at runtime on the next reload. An unreadable config raises no warning; the
// page already reports that failure.
func (s *PoolService) stateWarning() bool {
	content, err := s.Config.Active()
	if err != nil {
		return false
	}
	return !haproxycfg.HasServerStatePersistence(content)
}

// PoolsHandler lists every pool with member counts and live health.
type PoolsHandler struct{ *PoolService }

func (h *PoolsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cfg, snap, statsErr, err := h.load()
	if err != nil {
		http.Error(w, "Konfigurasi tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}
	pools := make([]poolView, 0, len(cfg.Pools))
	domains := h.domainsByBase()
	for _, p := range cfg.Pools {
		if len(p.Members) == 0 && p.Kind == "listen" {
			continue // e.g. the stats page: a listen section with no servers isn't a pool
		}
		pv := joinPool(p, snap)
		pv.Domains = domains[poolBase(p.Name)]
		pools = append(pools, pv)
	}
	renderTemplate(w, h.Templates, "pools.html", struct {
		Chrome
		Pools        []poolView
		StatsErr     string
		CanAdmin     bool
		StateWarning bool
		Summary      poolsSummary
	}{NewChrome(r, "pools"), pools, statsErr, userIsAdmin(r), h.stateWarning(), summarizePools(pools)})
}

type poolDetailData struct {
	Chrome
	Pool       poolView
	StatsErr   string
	CanOperate bool
	CanAdmin   bool
	KnownHosts []string
	Suggested  string
	// Prefill is the node address passed from the Nodes page ("?node=").
	Prefill string
	// PrefillRPS and PrefillStatic come from the time machine's "Terapkan".
	PrefillRPS      int
	PrefillStatic   string // "1", "0" or "" for the current setting
	PrefillIgnoreCF string
}

// PoolDetailHandler shows one pool's members and, for admins, the form to
// add a member. An htmx request returns only the members table, which the
// page polls and also re-fetches after any member change.
type PoolDetailHandler struct{ *PoolService }

func (h *PoolDetailHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cfg, snap, statsErr, err := h.load()
	if err != nil {
		http.Error(w, "Konfigurasi tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}
	p, ok := cfg.Pool(r.PathValue("name"))
	if !ok {
		http.Error(w, "Kelompok server tidak ditemukan", http.StatusNotFound)
		return
	}

	u, _ := auth.UserFromContext(r.Context())
	var hosts []string
	for _, n := range cfg.Nodes() {
		hosts = append(hosts, n.Host)
	}
	data := poolDetailData{
		Chrome:     NewChrome(r, "pools"),
		Pool:       joinPool(p, snap),
		StatsErr:   statsErr,
		CanOperate: u.Role.Can(store.CapRuntimeControl),
		CanAdmin:   u.Role.Can(store.CapManageConfig),
		KnownHosts: hosts,
		Suggested:  p.SuggestName(),
		Prefill:    r.URL.Query().Get("node"),
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("rps")); err == nil && n > 0 {
		data.PrefillRPS, data.PrefillStatic = n, r.URL.Query().Get("exclude_static")
		data.PrefillIgnoreCF = r.URL.Query().Get("ignore_cf")
	}
	if isHTMXRequest(r) {
		renderTemplate(w, h.Templates, "pool_members.html", data)
		return
	}
	renderTemplate(w, h.Templates, "pool_detail.html", data)
}

// NodesHandler lists every backend host and the pools it serves.
type NodesHandler struct{ *PoolService }

type nodeView struct {
	haproxycfg.Node
	Uses  []nodeUseView
	Up    int
	Total int
}

type nodeUseView struct {
	haproxycfg.NodeUse
	Live    stats.Server
	HasLive bool
}

func (h *NodesHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cfg, snap, statsErr, err := h.load()
	if err != nil {
		http.Error(w, "Konfigurasi tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var nodes []nodeView
	for _, n := range cfg.Nodes() {
		nv := nodeView{Node: n, Total: len(n.Uses)}
		for _, use := range n.Uses {
			uv := nodeUseView{NodeUse: use}
			if b, ok := snap.Backend(use.Pool); ok {
				for _, srv := range b.Servers {
					if srv.Name == use.Server {
						uv.Live, uv.HasLive = srv, true
						if srv.Up() {
							nv.Up++
						}
					}
				}
			}
			nv.Uses = append(nv.Uses, uv)
		}
		nodes = append(nodes, nv)
	}
	var poolNames []string
	for _, p := range cfg.Pools {
		if len(p.Members) > 0 || p.Kind == "backend" {
			poolNames = append(poolNames, p.Name)
		}
	}
	renderTemplate(w, h.Templates, "nodes.html", struct {
		Chrome
		Nodes        []nodeView
		Pools        []string
		StatsErr     string
		CanAdmin     bool
		CanRuntime   bool
		StateWarning bool
		Tiles        nodeTileValues
	}{NewChrome(r, "nodes"), nodes, poolNames, statsErr, userIsAdmin(r), userCanRuntime(r), h.stateWarning(), nodeTiles(nodes)})
}

func userIsAdmin(r *http.Request) bool {
	u, _ := auth.UserFromContext(r.Context())
	return u.Role.Can(store.CapManageConfig)
}

func userCanRuntime(r *http.Request) bool {
	u, _ := auth.UserFromContext(r.Context())
	return u.Role.Can(store.CapRuntimeControl)
}

// NodeActionHandler enables, drains, or maintenance-disables a node across all
// pools where it is used.
type NodeActionHandler struct{ *PoolService }

func (h *NodeActionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.FormValue("host"))
	action := strings.TrimSpace(r.FormValue("action"))
	if host == "" {
		http.Error(w, "host tidak boleh kosong", http.StatusBadRequest)
		return
	}
	var state runtime.ServerState
	switch action {
	case "ready":
		state = runtime.StateReady
	case "drain":
		state = runtime.StateDrain
	case "maint":
		state = runtime.StateMaint
	default:
		http.Error(w, "aksi tidak valid", http.StatusBadRequest)
		return
	}

	cfg, _, _, err := h.load()
	if err != nil {
		http.Error(w, "Konfigurasi tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}

	var affected []string
	if h.Runtime != nil {
		for _, n := range cfg.Nodes() {
			if n.Host == host {
				for _, use := range n.Uses {
					affected = append(affected, use.Pool+"/"+use.Server)
					_ = h.Runtime.SetServerState(use.Pool, use.Server, state)
				}
				break
			}
		}
	}

	u, _ := auth.UserFromContext(r.Context())
	if h.Audit != nil {
		_ = h.Audit.Record(store.AuditEntry{
			UserEmail: u.Email,
			RemoteIP:  clientIP(r),
			Action:    "node." + action,
			Target:    host,
			Detail:    strings.Join(affected, ", "),
		})
	}

	w.Header().Set("HX-Refresh", "true")
	http.Redirect(w, r, "/nodes", http.StatusSeeOther)
}

// NodeAddRedirect sends the Nodes page's "add to pool" form to the chosen
// pool's page with the node prefilled. It exists only because an HTML form
// can't put a select's value into the URL path by itself.
func NodeAddRedirect(w http.ResponseWriter, r *http.Request) {
	pool := r.URL.Query().Get("pool")
	node := r.URL.Query().Get("node")
	if !runtime.ValidName(pool) {
		http.Error(w, "kelompok tidak valid", http.StatusBadRequest)
		return
	}
	target := "/pools/" + pool
	if node != "" {
		target += "?node=" + url.QueryEscape(node)
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func memberSpecFromForm(r *http.Request) haproxycfg.MemberSpec {
	return haproxycfg.MemberSpec{
		Name:      strings.TrimSpace(r.FormValue("name")),
		Host:      strings.TrimSpace(r.FormValue("host")),
		Port:      strings.TrimSpace(r.FormValue("port")),
		Weight:    strings.TrimSpace(r.FormValue("weight")),
		Maxconn:   strings.TrimSpace(r.FormValue("maxconn")),
		Backup:    r.FormValue("backup") != "",
		Disabled:  r.FormValue("disabled") != "",
		CloneFrom: strings.TrimSpace(r.FormValue("clone_from")),
	}
}
