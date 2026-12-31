package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"html/template"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"time"

	"haproxy-gui/internal/actionlink"
	"haproxy-gui/internal/ai"
	"haproxy-gui/internal/appconfig"
	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/blocked"
	"haproxy-gui/internal/canary"
	"haproxy-gui/internal/certs"
	"haproxy-gui/internal/cfgfile"
	"haproxy-gui/internal/errorpages"
	"haproxy-gui/internal/fleet"
	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/license"
	"haproxy-gui/internal/omsdir"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/runtime"
	"haproxy-gui/internal/security"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/sysinfo"
	"haproxy-gui/internal/threatintel"
	"haproxy-gui/internal/timemachine"
	"haproxy-gui/internal/traffic"
	"haproxy-gui/internal/vpn"
	"haproxy-gui/internal/waf"
	"haproxy-gui/internal/web"
)

//go:embed static/*
var staticFS embed.FS

func init() {
	// Some hosts ship a /etc/mime.types that Go's mime package reads before
	// falling back to its own table, and that file doesn't always map ".js"
	// correctly (seen serving "text/plain" on the CentOS 7 target). Register
	// it explicitly so the static handler never depends on host mime config —
	// otherwise the browser refuses to run the script under our
	// X-Content-Type-Options: nosniff policy.
	mime.AddExtensionType(".js", "text/javascript; charset=utf-8")
	mime.AddExtensionType(".css", "text/css; charset=utf-8")
	mime.AddExtensionType(".woff2", "font/woff2")

	css, err := staticFS.ReadFile("static/app.css")
	if err != nil {
		log.Fatalf("static assets: %v", err)
	}
	sum := sha256.Sum256(css)
	web.SetAssetVersion(hex.EncodeToString(sum[:5]))
}

// staticFiles roots the embedded FS at "static/" — //go:embed keeps that
// prefix on every entry, but the "/static/" URL prefix is stripped before
// the file server ever sees the request, so serving staticFS directly 404s
// on every asset.
func staticFiles() fs.FS {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("static assets: %v", err)
	}
	return sub
}

func worldShapes() []web.WorldShape {
	raw, err := staticFS.ReadFile("static/world.json")
	if err != nil {
		log.Fatalf("static assets: %v", err)
	}
	shapes, err := web.LoadWorld(raw)
	if err != nil {
		log.Fatalf("world.json: %v", err)
	}
	return shapes
}

type routeDeps struct {
	templates        *template.Template
	store            *store.Store
	runtime          *runtime.Client
	cfgfile          *cfgfile.Store
	certs            *certs.Store
	provider         *auth.Provider
	dir              *omsdir.Client
	sys              *sysinfo.Sampler
	cfg              appconfig.Config
	policy           *policy.Engine
	actionLinks      *actionlink.Links // nil disables /a/{token}
	whitelist        *security.Whitelist
	canary           *canary.Watcher
	intel            *threatintel.Service // nil unless feeds or an AbuseIPDB key are configured
	geo              *geoip.Locator       // nil unless a GeoIP database is configured
	background       context.Context      // ends when the server stops; nil in tests
	wafClient        *waf.Client          // nil unless the WAF integration is on
	wafConfig        waf.Config
	wafControl       *waf.Control // runs the root helper behind the WAF page's buttons
	fleetHub         *fleet.Hub
	fleetMgr         *fleet.Manager // nil unless the licence includes fleet
	fleetCollect     func(context.Context, string) fleet.Report
	gate             *license.Gate // nil allows everything (tests, development)
	prover           web.BlockProver
	blocklistChanged func(target string, added bool)
}

// chain applies middleware in the order given: chain(h, a, b, c) runs
// a(b(c(h))), i.e. the first middleware listed is the outermost.
func chain(h http.Handler, mw ...func(http.Handler) http.Handler) http.Handler {
	for i := len(mw) - 1; i >= 0; i-- {
		h = mw[i](h)
	}
	return h
}

func timeMachineFacts(d routeDeps) web.TimeMachineFacts {
	f := web.TimeMachineFacts{Events: d.store}
	if d.geo != nil { // a nil *Locator in the interface would not compare equal to nil
		f.Geo = d.geo
	}
	return f
}

func buildRoutes(d routeDeps) http.Handler {
	mux := http.NewServeMux()

	// nil unless KONSOLGW_OMNIROUTE_URL, KONSOLGW_GEMINI_API_KEY or KONSOLGW_ANTHROPIC_API_KEY is set;
	// the AI handlers then answer from the offline MockProvider.
	aiProvider := ai.FromEnv(os.Getenv)
	if !d.gate.Allows("copilot") {
		aiProvider = nil // the Pro licence includes the live AI providers
	}

	requireAuth := auth.RequireAuth(d.store)
	// requireAPI also accepts a "Bearer kgw_..." API token, for third-party and
	// MCP callers of /api/v1; browser pages keep requireAuth (session only).
	requireAPI := auth.RequireAuthOrToken(d.store, d.store)
	requireRuntimeControl := auth.RequireCapability(store.CapRuntimeControl)
	requireViewLogs := auth.RequireCapability(store.CapViewLogs)
	requireViewQueue := auth.RequireCapability(store.CapViewQueue)
	requireViewAudit := auth.RequireCapability(store.CapViewAudit)
	requireManageConfig := auth.RequireCapability(store.CapManageConfig)
	requireManageUsers := auth.RequireCapability(store.CapManageUsers)
	requireManageSettings := auth.RequireCapability(store.CapManageSettings)
	requireViewSecurity := auth.RequireCapability(store.CapViewSecurity)
	requireManageIncidents := auth.RequireCapability(store.CapManageIncidents)
	secure := d.cfg.CookieSecure

	// --- public ---
	mux.Handle("GET /login", &auth.LoginHandler{Templates: d.templates})
	mux.Handle("POST /auth/login-password", &auth.PasswordLoginHandler{Auth: d.store, Templates: d.templates, CookieSecure: secure, Audit: d.store})
	mux.Handle("GET /auth/login", &auth.BeginLoginHandler{Provider: d.provider, CookieSecure: secure})
	mux.Handle("GET /auth/callback", &auth.CallbackHandler{Provider: d.provider, Store: d.store, CookieSecure: secure})
	mux.Handle("POST /auth/logout", chain(&auth.LogoutHandler{Store: d.store, CookieSecure: secure}, requireAuth))
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(staticFiles())))

	// --- viewer (read-only) ---
	summary := &web.SummaryBuilder{Rollup: d.store, Config: d.cfgfile, GeoOn: d.geo != nil}
	dashboard := &web.DashboardHandler{Summary: summary, Stats: d.runtime, Sys: d.sys, DiskPaths: d.cfg.SysDiskPaths, Templates: d.templates, LogPath: d.cfg.LogPath}
	mux.Handle("GET /{$}", chain(dashboard, requireAuth))
	mux.Handle("GET /api/dashboard", chain(dashboard, requireAuth))

	pools := &web.PoolService{Config: d.cfgfile, Stats: d.runtime, Runtime: d.runtime, Maps: d.runtime, Audit: d.store, Templates: d.templates}
	if d.certs != nil { // a nil *certs.Store in the interface would not compare equal to nil
		pools.Certs = d.certs
	}
	mux.Handle("GET /pools", chain(&web.PoolsHandler{PoolService: pools}, requireAuth))
	mux.Handle("GET /pools/new", chain(&web.PoolNewFormHandler{PoolService: pools}, requireAuth, requireManageConfig))
	mux.Handle("GET /pools/{name}", chain(&web.PoolDetailHandler{PoolService: pools}, requireAuth))
	mux.Handle("GET /pools/{name}/members/{member}/edit", chain(&web.PoolMemberEditForm{PoolService: pools}, requireAuth, requireManageConfig))
	mux.Handle("GET /search", chain(&web.SearchHandler{Sites: web.NewSiteList("", "", time.Now).List}, requireAuth, requireViewLogs))
	mux.Handle("GET /domains", chain(&web.DomainsHandler{PoolService: pools}, requireAuth))
	mux.Handle("GET /nodes", chain(&web.NodesHandler{PoolService: pools}, requireAuth))
	mux.Handle("GET /nodes/add-to-pool", chain(http.HandlerFunc(web.NodeAddRedirect), requireAuth, requireManageConfig))
	mux.Handle("POST /api/nodes/action", chain(&web.NodeActionHandler{PoolService: pools}, requireAuth, requireRuntimeControl, auth.RequireCSRF))

	auditHandler := &web.AuditHandler{Store: d.store, Templates: d.templates}
	mux.Handle("GET /audit", chain(auditHandler, requireAuth, requireViewAudit))
	mux.Handle("GET /audit/export", chain(&web.AuditExportHandler{Store: d.store}, requireAuth, requireViewAudit))

	certsHandler := &web.CertsHandler{Certs: d.certs, Templates: d.templates}
	mux.Handle("GET /certs", chain(certsHandler, requireAuth))

	// The admin VPN: a device added here reaches this server itself, so only
	// those who manage users may add one.
	vpnPage := &web.VPNPage{Control: vpn.Control{Script: "/usr/local/sbin/haproxy-gui-vpn", SudoBin: d.cfg.SudoBin}, Audit: d.store, Templates: d.templates}
	mux.Handle("GET /vpn", chain(http.HandlerFunc(vpnPage.Page), requireAuth, requireManageUsers))
	mux.Handle("POST /api/vpn/add", chain(http.HandlerFunc(vpnPage.Add), requireAuth, requireManageUsers, auth.RequireCSRF))
	mux.Handle("POST /api/vpn/remove", chain(http.HandlerFunc(vpnPage.Remove), requireAuth, requireManageUsers, auth.RequireCSRF))

	// /logs and /traffic share one cache, so the log is scanned once at a time.
	logCache := &traffic.WindowCache{}
	logHandler := &web.LogHandler{Path: d.cfg.LogPath, Templates: d.templates, Cache: logCache}
	mux.Handle("GET /logs", chain(logHandler, requireAuth, requireViewLogs))

	errPagesMgr := errorpages.NewManager("")
	errorPagesHandler := &web.ErrorPagesHandler{Manager: errPagesMgr, Audit: d.store, Templates: d.templates, Config: d.cfgfile}
	mux.Handle("GET /config/error-pages", chain(errorPagesHandler, requireAuth, requireManageConfig))
	mux.Handle("POST /api/config/error-pages/{code}", chain(&web.ErrorPageSaveAction{Manager: errPagesMgr, Audit: d.store, Templates: d.templates}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("GET /api/config/error-pages/{code}/preview", &web.ErrorPagePreviewHandler{Manager: errPagesMgr})
	mux.Handle("POST /api/config/error-pages/{code}/preview", &web.ErrorPagePreviewHandler{Manager: errPagesMgr})
	mux.Handle("GET /api/config/error-pages/{code}/preset", &web.ErrorPagePresetHandler{})

	queueHandler := &web.QueueHandler{Store: d.store, Runtime: d.runtime, Templates: d.templates}
	mux.Handle("GET /queue", chain(queueHandler, requireAuth, requireViewQueue))
	mux.Handle("POST /api/queue/clear", chain(&web.QueueClearAction{Store: d.store, Audit: d.store}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	mux.Handle("POST /api/queue/release-ip", chain(&web.QueueReleaseIPAction{Runtime: d.runtime, Audit: d.store}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	mux.Handle("POST /api/queue/forward-incident", chain(&web.QueueForwardIncidentAction{Store: d.store, Audit: d.store}, requireAuth, requireManageIncidents, auth.RequireCSRF))
	mux.Handle("GET /queue/waiting-room", &web.QueueWaitingRoomHandler{Manager: errPagesMgr})

	securityHandler := &web.SecurityHandler{Store: d.store, Templates: d.templates}
	if d.whitelist != nil { // same nil-interface caveat as intel
		securityHandler.Whitelist = d.whitelist
	}
	ipHandler := &web.SecurityIPHandler{Store: d.store, Templates: d.templates}
	apiSecEvents := &web.APIV1SecurityEventsHandler{Store: d.store}
	apiSecEvent := &web.APIV1SecurityEventHandler{Store: d.store}
	if d.intel != nil { // assigning a nil *Service would make the interface non-nil
		securityHandler.Intel, ipHandler.Intel = d.intel, d.intel
		apiSecEvents.Intel, apiSecEvent.Intel = d.intel, d.intel
	}
	if d.geo != nil { // same nil-interface caveat as intel
		securityHandler.Geo, ipHandler.Geo = d.geo, d.geo
		apiSecEvents.Geo, apiSecEvent.Geo = d.geo, d.geo
	}
	geoBlock := &web.GeoBlock{Service: pools, Settings: d.store, Templates: d.templates, ListPath: haproxycfg.GeoFile, AllowPath: "/etc/haproxy/maps/allowlist_ip.lst"}
	if d.geo != nil { // same nil-interface caveat as intel
		geoBlock.Lists = d.geo
		if d.background != nil {
			go geoBlock.Run(d.background, time.Hour)
		}
	}
	mux.Handle("GET /security/geo", chain(http.HandlerFunc(geoBlock.Page), requireAuth, requireViewSecurity))
	mux.Handle("POST /api/geo", chain(http.HandlerFunc(geoBlock.Save), requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/geo/delete", chain(http.HandlerFunc(geoBlock.Delete), requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/geo/sync", chain(http.HandlerFunc(geoBlock.Sync), requireAuth, requireManageConfig, auth.RequireCSRF))
	cache := &web.CachePage{Service: pools, Templates: d.templates, LogPath: d.cfg.LogPath}
	if d.runtime != nil {
		cache.Show = d.runtime.ShowCache
	}
	mux.Handle("GET /cache", chain(http.HandlerFunc(cache.Page), requireAuth))
	mux.Handle("GET /cache/{pool}/files", chain(http.HandlerFunc(cache.Files), requireAuth, requireViewLogs))
	mux.Handle("POST /api/cache-flush", chain(http.HandlerFunc(cache.Flush), requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/cache/{pool}", chain(http.HandlerFunc(cache.Save), requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/cache/{pool}/preview", chain(http.HandlerFunc(cache.Preview), requireAuth, requireManageConfig, auth.RequireCSRF))
	bots := &web.CrawlerPage{Service: pools, Rollup: d.store, Templates: d.templates, DenyPath: haproxycfg.CrawlerDenyFile, LogPath: haproxycfg.CrawlerLogFile}
	challenge := &web.ChallengePage{Service: pools, Rollup: d.store, Templates: d.templates,
		OnPath: haproxycfg.ChallengeOnFile, LogPath: haproxycfg.ChallengeLogFile, ExemptPath: haproxycfg.ChallengeExemptFile,
		HTTPMap: "/etc/haproxy/maps/hosts_http.map", HTTPSMap: "/etc/haproxy/maps/hosts_https.map"}
	mux.Handle("GET /security/challenge", chain(http.HandlerFunc(challenge.Page), requireAuth, requireViewSecurity))
	mux.Handle("GET /security/challenge/guide", chain(http.HandlerFunc(challenge.Guide), requireAuth, requireViewSecurity))
	mux.Handle("GET /guide", chain(http.HandlerFunc(challenge.GuideAll), requireAuth))
	mux.Handle("POST /api/challenge", chain(http.HandlerFunc(challenge.Save), requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("GET /security/bots", chain(http.HandlerFunc(bots.Page), requireAuth, requireViewSecurity))
	mux.Handle("POST /api/bots", chain(http.HandlerFunc(bots.Save), requireAuth, requireManageConfig, auth.RequireCSRF))

	attacks := &web.AttacksHandler{Rollup: d.store, Store: d.store, Templates: d.templates}
	if d.policy != nil {
		attacks.Policy = d.policy
	}
	mux.Handle("GET /security", chain(attacks, requireAuth, requireViewSecurity))
	mux.Handle("GET /security/export.csv", chain(http.HandlerFunc(attacks.Export), requireAuth, requireViewSecurity))
	mux.Handle("GET /security/engine", chain(securityHandler, requireAuth, requireViewSecurity))
	mux.Handle("POST /api/security/whitelist", chain(&web.SecurityWhitelistAction{Whitelist: securityHandler.Whitelist, Audit: d.store}, requireAuth, requireManageSettings, auth.RequireCSRF))
	mux.Handle("GET /security/events/{id}", chain(&web.SecurityEventDetail{Store: d.store, Templates: d.templates}, requireAuth, requireViewSecurity))
	mux.Handle("GET /security/ip/{ip}", chain(ipHandler, requireAuth, requireViewSecurity))
	mux.Handle("POST /api/security/events/{id}/status", chain(&web.SecurityEventStatusAction{Store: d.store, Audit: d.store}, requireAuth, requireManageIncidents, auth.RequireCSRF))

	// --- incident management & evidence bundle (P7) ---
	mux.Handle("GET /incidents", chain(&web.IncidentsHandler{Store: d.store, Templates: d.templates}, requireAuth, requireViewSecurity))
	mux.Handle("GET /incidents/new", chain(&web.IncidentNewHandler{Store: d.store, Audit: d.store, Templates: d.templates}, requireAuth, requireManageIncidents))
	mux.Handle("POST /incidents/new", chain(&web.IncidentNewHandler{Store: d.store, Audit: d.store, Templates: d.templates}, requireAuth, requireManageIncidents, auth.RequireCSRF))
	mux.Handle("GET /incidents/{id}", chain(&web.IncidentDetailHandler{Store: d.store, Templates: d.templates}, requireAuth, requireViewSecurity))
	mux.Handle("GET /incidents/{id}/export", chain(&web.IncidentExportHandler{Store: d.store}, requireAuth, requireViewSecurity))
	mux.Handle("POST /api/incidents/{id}/status", chain(&web.IncidentStatusAction{Store: d.store, Audit: d.store}, requireAuth, requireManageIncidents, auth.RequireCSRF))
	mux.Handle("POST /api/incidents/{id}/notes", chain(&web.IncidentNoteAction{Store: d.store, Audit: d.store}, requireAuth, requireManageIncidents, auth.RequireCSRF))
	mux.Handle("POST /api/incidents/{id}/link", chain(&web.IncidentLinkAction{Store: d.store, Audit: d.store}, requireAuth, requireManageIncidents, auth.RequireCSRF))
	mux.Handle("POST /api/incidents/{id}/ai-analyze", chain(&web.AIIncidentAnalyzeHandler{Store: d.store, Provider: aiProvider}, requireAuth, requireViewSecurity, auth.RequireCSRF))
	mux.Handle("POST /api/security/events/{id}/ai-analyze", chain(&web.AISecurityAnalyzeHandler{Store: d.store, Provider: aiProvider}, requireAuth, requireViewSecurity, auth.RequireCSRF))

	aclHandler := &web.AclHandler{
		Files: []web.MapFile{
			{Label: "HTTP host routing", Path: "/etc/haproxy/maps/hosts_http.map", HasValue: true, ValueIsPool: true},
			{Label: "HTTPS host routing", Path: "/etc/haproxy/maps/hosts_https.map", HasValue: true, ValueIsPool: true},
			{Label: "HTTP -> HTTPS redirect list", Path: "/etc/haproxy/maps/https_redirect.lst", HasValue: false},
			{Label: "Stats page allowed IPs", Path: "/etc/haproxy/maps/admin_allow.lst", HasValue: false},
			{Label: "Blocklist IP", Path: "/etc/haproxy/maps/blocklist_ip.lst", HasValue: false, IsBlocklist: true},
			{Label: "Allowlist IP (Bypass limit & block)", Path: "/etc/haproxy/maps/allowlist_ip.lst", HasValue: false},
			{Label: "Rate Limit Host", Path: "/etc/haproxy/maps/ratelimit_host.map", HasValue: true, ValueIsPool: false},
		},
		Runtime:   d.runtime,
		Audit:     d.store,
		Templates: d.templates,
		Config:    d.cfgfile,

		BlocklistChanged: d.blocklistChanged,
	}
	mux.Handle("GET /acl", chain(aclHandler, requireAuth))

	// --- runtime control (server enable/disable/drain/weight, ACL edits) ---
	serverAction := &web.ServerActionHandler{Runtime: d.runtime, Audit: d.store, Refresh: d.runtime, Sys: d.sys, DiskPaths: d.cfg.SysDiskPaths, Templates: d.templates}
	mux.Handle("POST /api/servers/action", chain(serverAction, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	mux.Handle("POST /api/acl/add", chain(&web.AclAddHandler{AclHandler: aclHandler}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	mux.Handle("POST /api/acl/edit", chain(&web.AclEditHandler{AclHandler: aclHandler}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	mux.Handle("POST /api/acl/delete", chain(&web.AclDeleteHandler{AclHandler: aclHandler}, requireAuth, requireRuntimeControl, auth.RequireCSRF))

	// --- manage config (config editor, pools/members, rate limits, certs) ---
	configHandler := &web.ConfigHandler{Config: d.cfgfile, Audit: d.store, Templates: d.templates}
	mux.Handle("GET /config", chain(configHandler, requireAuth, requireManageConfig))
	mux.Handle("POST /api/config/validate", chain(&web.ValidateAction{Config: d.cfgfile, Templates: d.templates}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/config/apply", chain(&web.SaveApplyAction{Config: d.cfgfile, Audit: d.store, Templates: d.templates, Canary: d.canary}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/config/rollback", chain(&web.RollbackAction{Config: d.cfgfile, Audit: d.store, Templates: d.templates}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("GET /api/config/backup/download", chain(&web.BackupDownloadAction{Config: d.cfgfile}, requireAuth, requireManageConfig))
	mux.Handle("POST /api/config/backup/delete", chain(&web.BackupDeleteAction{Config: d.cfgfile, Audit: d.store, Templates: d.templates}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/haproxy/restart", chain(&web.RestartServiceAction{Service: d.cfgfile, Audit: d.store, Templates: d.templates}, requireAuth, requireManageConfig, auth.RequireCSRF))

	// Adding/removing pool members rewrites haproxy.cfg and reloads, so it
	// sits with the config editor's capability; state/weight stay under
	// runtime control above.
	mux.Handle("POST /api/pools/{name}/members/preview", chain(&web.PoolMemberPreview{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/members/add", chain(&web.PoolMemberAdd{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/members/edit/preview", chain(&web.PoolMemberEditPreview{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/members/edit/apply", chain(&web.PoolMemberEditApply{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/members/remove", chain(&web.PoolMemberRemove{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/new/preview", chain(&web.PoolNewPreview{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/new/apply", chain(&web.PoolNewApply{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/rate-limit/preview", chain(&web.RateLimitPreview{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/rate-limit/apply", chain(&web.RateLimitApply{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/rate-limit/remove", chain(&web.RateLimitRemove{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/toggle-state", chain(&web.PoolToggleStateAction{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("GET /pools/{name}/domains", chain(&web.PoolDomainsFragment{PoolService: pools}, requireAuth))
	mux.Handle("POST /api/pools/{name}/domains/preview", chain(&web.PoolDomainPreview{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/domains/apply", chain(&web.PoolDomainApply{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/server-state/repair", chain(&web.ServerStateRepairAction{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/pools/{name}/delete", chain(&web.PoolDeleteAction{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))

	mux.Handle("POST /api/certs/upload", chain(&web.CertUploadHandler{
		Stager: d.certs, StagingDir: d.cfg.StagingDir, Audit: d.store, Templates: d.templates,
	}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/certs/install", chain(&web.CertInstallHandler{
		Installer: d.certs, Audit: d.store, Templates: d.templates,
	}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/certs/remove", chain(&web.CertRemoveHandler{
		Remover: d.certs, Audit: d.store, Templates: d.templates,
	}, requireAuth, requireManageConfig, auth.RequireCSRF))

	// --- manage users, manage settings ---
	usersHandler := &web.UsersHandler{Store: d.store, Audit: d.store, Templates: d.templates}
	mux.Handle("GET /users", chain(usersHandler, requireAuth, requireManageUsers))
	mux.Handle("POST /api/users/update", chain(&web.UserUpdateHandler{Store: d.store, Audit: d.store, Templates: d.templates}, requireAuth, requireManageUsers, auth.RequireCSRF))
	mux.Handle("POST /api/users/create", chain(&web.UserCreateHandler{Store: d.store, Audit: d.store, Templates: d.templates}, requireAuth, requireManageUsers, auth.RequireCSRF))
	mux.Handle("GET /api/users/search", chain(&web.UserSearchHandler{Directory: d.dir, Templates: d.templates}, requireAuth, requireManageUsers))

	mux.Handle("POST /api/profile/language", chain(&web.ProfileLanguageHandler{Store: d.store}, requireAuth, auth.RequireCSRF))
	mux.Handle("POST /api/profile/password", chain(&web.ProfilePasswordHandler{Store: d.store, Audit: d.store}, requireAuth, auth.RequireCSRF))
	mux.Handle("POST /api/profile/totp", chain(&web.ProfileTOTPHandler{Store: d.store, Audit: d.store}, requireAuth, auth.RequireCSRF))

	trafficMap := &web.TrafficMap{Rollup: d.store, Config: d.cfgfile, GeoOn: d.geo != nil, World: worldShapes()}
	mux.Handle("GET /traffic", chain(&web.TrafficHandler{LogPath: d.cfg.LogPath, Templates: d.templates, Cache: logCache, Map: trafficMap}, requireAuth))
	live := &web.TrafficLive{LogPath: d.cfg.LogPath}
	if d.geo != nil { // same nil-interface caveat as intel
		live.Geo = d.geo
	}
	mux.Handle("GET /api/traffic/live", chain(live, requireAuth))
	// Alerts live on the Perhatian tab of the Pusat Keamanan; the old page
	// name keeps working for bookmarks and notification links.
	secopsPage := &web.SecopsHandler{Store: d.store, Templates: d.templates, LogPath: d.cfg.LogPath, Config: pools.Config, Policy: d.policy}
	mux.Handle("GET /secops", chain(secopsPage, requireAuth, requireViewSecurity))
	mux.Handle("GET /alerts", http.RedirectHandler("/secops", http.StatusMovedPermanently))
	mux.Handle("POST /api/alerts/{id}/ack", chain(&web.AlertAckHandler{Store: d.store, Audit: d.store}, requireAuth, requireManageIncidents, auth.RequireCSRF))

	// The old config page is split in three: /config (editor, service,
	// backups), /settings (Redis queue) and /ai-integrations (MCP, API tokens).
	mux.Handle("GET /settings", chain(&web.SettingsPageHandler{Settings: d.store, Tokens: d.store, Templates: d.templates, Page: "settings"}, requireAuth, requireManageSettings))
	mux.Handle("GET /ai-integrations", chain(&web.SettingsPageHandler{Settings: d.store, Tokens: d.store, Templates: d.templates, Page: "integrations"}, requireAuth, requireManageSettings))
	mux.Handle("POST /api/settings/api-tokens", chain(&web.APITokenCreateAction{Store: d.store, Audit: d.store, Templates: d.templates}, requireAuth, requireManageSettings, auth.RequireCSRF))
	mux.Handle("POST /api/settings/api-tokens/revoke", chain(&web.APITokenRevokeAction{Store: d.store, Audit: d.store}, requireAuth, requireManageSettings, auth.RequireCSRF))
	mux.Handle("POST /api/settings/redis/test", chain(&web.RedisTestAction{Templates: d.templates}, requireAuth, requireManageSettings, auth.RequireCSRF))
	mux.Handle("POST /api/settings/redis", chain(&web.RedisSaveAction{Store: d.store, Audit: d.store, Templates: d.templates}, requireAuth, requireManageSettings, auth.RequireCSRF))
	mux.Handle("POST /api/settings/queue-token/generate", chain(&web.QueueTokenGenerateAction{Store: d.store, Audit: d.store, Templates: d.templates}, requireAuth, requireManageSettings, auth.RequireCSRF))

	// --- Observability: Prometheus scrape target and the weekly report ---
	mux.Handle("GET /metrics", chain(&web.MetricsHandler{Store: d.store, Stats: d.runtime, Engine: d.policy}, requireAPI, requireViewSecurity))
	mux.Handle("GET /reports/weekly", chain(&web.WeeklyReportHandler{Store: d.store, Templates: d.templates}, requireAuth, requireViewSecurity))

	// --- AI copilot: read-only tools, answers become Policy Engine proposals ---
	toolbox := &web.CopilotToolbox{Store: d.store, Stats: d.runtime}
	if d.intel != nil {
		toolbox.Intel = d.intel
	}
	mux.Handle("GET /ask", chain(&web.CopilotPageHandler{Templates: d.templates, Enabled: aiProvider != nil}, requireAuth, requireViewSecurity))
	mux.Handle("POST /api/ai/ask", chain(&web.CopilotAskHandler{Provider: aiProvider, Toolbox: toolbox, Engine: d.policy, Audit: d.store, Templates: d.templates}, requireAuth, requireViewSecurity, auth.RequireCSRF))

	// --- Integrations: the coraza-spoa WAF (read-only) ---
	integrations := &web.IntegrationsHandler{Config: d.wafConfig, Haproxy: d.cfgfile, Store: d.store, Sites: pools.WAFSites, Templates: d.templates}
	apiWAFStatus := &web.APIV1WAFStatusHandler{Config: d.wafConfig, Haproxy: d.cfgfile}
	if d.wafClient != nil { // a nil *Client in the interface would not compare equal to nil
		integrations.WAF, apiWAFStatus.WAF = d.wafClient, d.wafClient
	}
	mux.Handle("GET /waf", chain(integrations, requireAuth, requireViewSecurity))
	mux.Handle("GET /integrations", http.RedirectHandler("/waf", http.StatusMovedPermanently)) // the page's first name
	mux.Handle("GET /api/v1/waf/status", chain(apiWAFStatus, requireAPI, requireViewSecurity))
	wafActions := &web.WAFActions{PoolService: pools, Control: d.wafControl, WAFConfig: d.wafConfig}
	if d.wafClient != nil {
		wafActions.WAF = d.wafClient
	}
	mux.Handle("POST /api/layers/enable", chain(&web.LayersEnable{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/layers/disable", chain(&web.LayersDisable{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/blocklist/enforce", chain(&web.BlocklistEnforce{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/blocklist/probe", chain(&web.ProbeRun{Prover: d.prover, Targets: blocklistTargets, Audit: d.store}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	mux.Handle("POST /api/blocklist/probe/install", chain(&web.ProbeInstall{PoolService: pools, After: func() { go proveAll(d.prover) }}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/fingerprint/enable", chain(&web.FingerprintEnforce{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/traps/enable", chain(&web.TrapsEnforce{PoolService: pools}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/waf/connect", chain(&web.WAFConnect{WAFActions: wafActions}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/waf/disconnect", chain(&web.WAFDisconnect{WAFActions: wafActions}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/waf/mode", chain(&web.WAFMode{WAFActions: wafActions}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("POST /api/waf/restart", chain(&web.WAFRestart{WAFActions: wafActions}, requireAuth, requireManageConfig, auth.RequireCSRF))
	mux.Handle("GET /api/v1/waf/events", chain(&web.APIV1WAFEventsHandler{Store: d.store}, requireAPI, requireViewSecurity))

	// --- Policy Engine: the single gate for automated and proposed changes ---
	requirePolicyView := requireViewSecurity
	mux.Handle("GET /policy", chain(&web.PolicyHandler{Engine: d.policy, Store: d.store, Templates: d.templates, Edition: d.gate.Describe()}, requireAuth, requirePolicyView))

	// --- Fleet: nodes push signed-in reports (shared-secret bearer, own auth) ---
	if d.fleetHub != nil {
		mux.Handle("POST /api/v1/fleet/report", d.fleetHub)
		mux.Handle("GET /fleet", chain(&web.FleetPageHandler{Hub: d.fleetHub, Enabled: d.fleetHub.Token != "", Active: d.fleetHub.Active, Templates: d.templates}, requireAuth, requireViewSecurity))
		if d.fleetMgr != nil {
			setup := &web.FleetSetup{Manager: d.fleetMgr, Collect: d.fleetCollect, CertPath: web.CertPathIn(d.cfg.SSLDir), Audit: d.store, Templates: d.templates}
			mux.Handle("GET /fleet/setup", chain(http.HandlerFunc(setup.Page), requireAuth, requireManageSettings))
			mux.Handle("POST /fleet/setup/hub", chain(http.HandlerFunc(setup.EnableHub), requireAuth, requireManageSettings, auth.RequireCSRF))
			mux.Handle("POST /fleet/setup/hub/node", chain(http.HandlerFunc(setup.AddNode), requireAuth, requireManageSettings, auth.RequireCSRF))
			mux.Handle("POST /fleet/setup/hub/node/remove", chain(http.HandlerFunc(setup.RemoveNode), requireAuth, requireManageSettings, auth.RequireCSRF))
			mux.Handle("POST /fleet/setup/node", chain(http.HandlerFunc(setup.ConnectNode), requireAuth, requireManageSettings, auth.RequireCSRF))
			mux.Handle("POST /fleet/setup/off", chain(http.HandlerFunc(setup.Disable), requireAuth, requireManageSettings, auth.RequireCSRF))
		}
	}
	if d.actionLinks != nil {
		mux.Handle("GET /a/{token}", chain(&web.ActionLinkPage{Links: d.actionLinks, Engine: d.policy}, requireAuth, requireRuntimeControl))
		mux.Handle("POST /a/{token}", chain(&web.ActionLinkPage{Links: d.actionLinks, Engine: d.policy}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	}
	for _, verb := range []string{"approve", "reject", "revert"} {
		mux.Handle("POST /api/policy/{id}/"+verb, chain(&web.PolicyDecisionAction{Engine: d.policy, Verb: verb}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	}
	mux.Handle("POST /api/policy/propose", chain(&web.PolicyProposeAction{Engine: d.policy}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	mux.Handle("POST /api/policy/bulk", chain(&web.PolicyBulkAction{Engine: d.policy}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	mux.Handle("POST /api/policy/kill-switch", chain(&web.PolicyKillSwitchAction{Engine: d.policy}, requireAuth, requireRuntimeControl, auth.RequireCSRF))
	mux.Handle("POST /api/policy/config", chain(&web.PolicyConfigAction{Engine: d.policy}, requireAuth, requireManageSettings, auth.RequireCSRF))
	machine := &web.TimeMachine{Service: pools, Audit: d.store, Templates: d.templates, Runner: &timemachine.Runner{
		LogPath: d.cfg.LogPath,
		Allow:   func() []netip.Prefix { return web.ReadPrefixes("/etc/haproxy/maps/allowlist_ip.lst") },
		HostMap: func() map[string]bool { return web.ReadHosts("/etc/haproxy/maps/ratelimit_host.map") },
		Facts:   timeMachineFacts(d),
	}}
	mux.Handle("GET /security/simulate", chain(http.HandlerFunc(machine.Page), requireAuth, requireViewSecurity))
	mux.Handle("POST /api/simulate", chain(http.HandlerFunc(machine.Start), requireAuth, requireViewSecurity, auth.RequireCSRF))
	mux.Handle("GET /api/simulate/{id}", chain(http.HandlerFunc(machine.Status), requireAuth, requireViewSecurity))
	mux.Handle("POST /api/simulate/{id}/cancel", chain(http.HandlerFunc(machine.Cancel), requireAuth, requireViewSecurity, auth.RequireCSRF))
	mux.Handle("GET /api/policy/replay", chain(&web.PolicyReplayHandler{Engine: d.policy, LogPath: d.cfg.LogPath}, requireAuth, requireViewSecurity))
	mux.Handle("POST /api/v1/policy/check", chain(&web.APIV1PolicyCheckHandler{Engine: d.policy}, requireAPI, requireViewSecurity, auth.RequireCSRF))

	// --- HTTP API /api/v1 (C1-4) ---
	mux.Handle("GET /api/v1/status", chain(&web.APIV1StatusHandler{Stats: d.runtime, Sys: d.sys, DiskPaths: d.cfg.SysDiskPaths}, requireAPI))
	mux.Handle("GET /api/v1/backends", chain(&web.APIV1BackendsHandler{Stats: d.runtime, Config: d.cfgfile}, requireAPI))
	mux.Handle("GET /api/v1/servers", chain(&web.APIV1ServersHandler{Stats: d.runtime}, requireAPI))
	mux.Handle("GET /api/v1/nodes", chain(&web.APIV1NodesHandler{Config: d.cfgfile, Stats: d.runtime}, requireAPI))
	mux.Handle("GET /api/v1/sessions", chain(&web.APIV1SessionsHandler{Config: d.cfgfile, Stats: d.runtime}, requireAPI))
	mux.Handle("GET /api/v1/waiting-room", chain(&web.APIV1WaitingRoomHandler{LogPath: d.cfg.LogPath}, requireAPI))
	mux.Handle("GET /api/v1/traffic/timeseries", chain(&web.APIV1TrafficSeriesHandler{LogPath: d.cfg.LogPath}, requireAPI))
	mux.Handle("GET /api/v1/traffic/errors", chain(&web.APIV1TrafficErrorsHandler{LogPath: d.cfg.LogPath}, requireAPI))
	mux.Handle("GET /api/v1/security/events", chain(apiSecEvents, requireAPI, requireViewSecurity))
	blockedDeps := blocked.Deps{
		Policy:    d.store,
		Events:    d.store,
		Blocklist: blocked.FileBlocklist{Path: blocklistPath},
		Proofs:    d.store,
		WAF: blocked.WAFFunc(func() bool {
			c, err := d.cfgfile.Active()
			return err == nil && haproxycfg.WAFBlocking(c)
		}),
	}
	ipProfile := &web.APIV1IPProfileHandler{Store: d.store, LogPath: d.cfg.LogPath, Blocked: &blockedDeps}
	if d.intel != nil { // a nil *Service in the interface would not compare equal to nil
		ipProfile.Intel = d.intel
	}
	if d.geo != nil {
		ipProfile.Geo = d.geo
	}
	mux.Handle("GET /api/v1/security/ip/{ip}", chain(ipProfile, requireAPI, requireViewSecurity))
	mux.Handle("GET /api/v1/waf/top-rules", chain(&web.APIV1WAFTopRulesHandler{Store: d.store}, requireAPI, requireViewSecurity))
	secopsPage.Blocked = &blockedDeps
	mux.Handle("GET /api/v1/blocked", chain(&web.APIV1BlockedHandler{Deps: blockedDeps}, requireAPI, requireViewSecurity))
	mux.Handle("POST /api/v1/attacks/clusters/propose", chain(&web.APIV1ClusterProposeHandler{Events: d.store, Policy: d.policy}, requireAPI, requireViewSecurity, auth.RequireCSRF))
	mux.Handle("GET /api/v1/blocked/{ip}", chain(&web.APIV1BlockedIPHandler{Deps: blockedDeps}, requireAPI, requireViewSecurity))
	for _, kind := range []string{"clusters", "frontends", "crawlers"} {
		mux.Handle("GET /api/v1/attacks/"+kind, chain(&web.APIV1AttacksHandler{Kind: kind, Events: d.store}, requireAPI, requireViewSecurity))
	}
	mux.Handle("GET /security/blocked", chain(&web.BlockedPage{Deps: blockedDeps, Templates: d.templates, Config: d.cfgfile, FirewallSync: firewallSyncInstalled}, requireAuth, requireViewSecurity))
	mux.Handle("GET /api/v1/security/events/{id}", chain(apiSecEvent, requireAPI, requireViewSecurity))
	mux.Handle("GET /api/v1/traffic", chain(&web.APIV1TrafficHandler{LogPath: d.cfg.LogPath}, requireAPI))
	mux.Handle("GET /api/v1/incidents", chain(&web.APIV1IncidentsHandler{Store: d.store}, requireAPI, requireViewSecurity))
	mux.Handle("GET /api/v1/incidents/{id}", chain(&web.APIV1IncidentDetailHandler{Store: d.store}, requireAPI, requireViewSecurity))

	mux.Handle("POST /api/v1/proposals", chain(&web.APIV1ProposalHandler{Store: d.store, Audit: d.store, Policy: d.policy}, requireAPI, requireViewSecurity, auth.RequireCSRF))

	// --- MCP over HTTP: remote MCP clients (Claude Code, Cursor, n8n, ...) that
	// take a URL + Authorization header instead of launching konsolgw-mcp. Token
	// only; each tool call re-enters mux so /api/v1 checks apply unchanged. ---
	mcpHandler := web.NewMCPHandler(mux)
	mux.Handle("OPTIONS /mcp", http.HandlerFunc(mcpHandler.Preflight))
	mux.Handle("/mcp", chain(mcpHandler, auth.RequireAPIToken(d.store)))

	// --- external API (own bearer-token auth, not the browser session/CSRF
	// flow above — callers here are the Incident Management module or an
	// external system per the roadmap, not a logged-in browser) ---
	mux.Handle("POST /api/queue/ratelimit-events/consume", &web.QueueConsumeAction{Store: d.store})

	return securityHeaders(mux)
}

// securityHeaders sets a strict, no-CDN Content-Security-Policy and other
// standard hardening headers on every response. htmx is served locally from
// /static, so 'self' is sufficient. frame-ancestors 'self' and SAMEORIGIN allow
// internal sandboxed live preview iframes (such as the error page previewer).
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
