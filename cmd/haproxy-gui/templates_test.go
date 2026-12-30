package main

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/blocked"
	"haproxy-gui/internal/certs"
	"haproxy-gui/internal/cfgfile"
	"haproxy-gui/internal/fleet"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/vpn"
	"haproxy-gui/internal/waf"
	"haproxy-gui/internal/web"
)

// These tests render the pool/node pages through the real embedded
// templates, so a template typo fails "go test" instead of a live page.
// Set PREVIEW_DIR to also write each page out as HTML for a visual check.

type fileConfig struct{ content string }

func (f fileConfig) Active() (string, error) { return f.content, nil }
func (f fileConfig) Validate(string) (cfgfile.ValidateResult, error) {
	return cfgfile.ValidateResult{OK: true, Output: "Configuration file is valid"}, nil
}
func (f fileConfig) SaveDraft(string, string) (string, error) { return "", nil }
func (f fileConfig) Apply(string) (cfgfile.ApplyResult, error) {
	return cfgfile.ApplyResult{OK: true}, nil
}

// Real backups carry an int64 Size (os.FileInfo.Size); the page used to fail
// as soon as one existed, which an empty fixture never exercised.
func (f fileConfig) ListBackups() ([]cfgfile.Backup, error) {
	return []cfgfile.Backup{
		{Name: "haproxy.cfg.bak-1792045394840025288", Size: 26897, ModTime: time.Now(), IsEncrypted: true},
		{Name: "haproxy.cfg.bak-1790000000000000000", Size: 0, ModTime: time.Now()},
	}, nil
}
func (f fileConfig) GetBackupPath(name string) (string, error) { return "", nil }
func (f fileConfig) ReadBackup(name string) (string, error)    { return f.content, nil }
func (f fileConfig) DeleteBackup(name string) error            { return nil }

// cannedProvider answers every copilot turn with a final answer.
type cannedProvider struct{}

func (cannedProvider) Analyze(_ context.Context, _, user string) (string, error) {
	// Fetch the IP first: recommendations are kept only when the target
	// appeared in tool data.
	if !strings.Contains(user, "<tool_result") {
		return `{"tool":"ip_profile","args":{"ip":"203.0.113.77"}}`, nil
	}
	return `{"final":{"answer":"Lonjakan SQLi dari satu IP","timeline":["09:00 lonjakan","09:02 5xx"],"recommendations":[{"action":"block_ip","target":"203.0.113.77","reason":"SQLi","confidence":0.9}]}}`, nil
}

type noopExecutor struct{}

func (noopExecutor) BlockIP(string) error      { return nil }
func (noopExecutor) UnblockIP(string) error    { return nil }
func (noopExecutor) Drain(_, _ string) error   { return nil }
func (noopExecutor) Undrain(_, _ string) error { return nil }

type fixedSettings struct{ redis store.RedisSettings }

func (f fixedSettings) GetRedisSettings() (store.RedisSettings, error) { return f.redis, nil }
func (f fixedSettings) SetRedisSettings(store.RedisSettings) error     { return nil }
func (f fixedSettings) GetQueueAPIToken() (string, error)              { return "", nil }
func (f fixedSettings) SetQueueAPIToken(string) error                  { return nil }

// fixedTokens serves one active and one revoked API token so the Settings
// section and the one-time result partial render with the real templates.
type fixedTokens struct{}

func (fixedTokens) ListAPITokens() ([]store.APIToken, error) {
	return []store.APIToken{
		{ID: 2, Name: "n8n-prod", Prefix: "kgw_abcd", CreatedBy: "admin@cni.net.id", CreatedAt: time.Now()},
		{ID: 1, Name: "old-test", Prefix: "kgw_zzzz", CreatedAt: time.Now(), Revoked: true},
	}, nil
}

func (fixedTokens) CreateAPIToken(name, by string) (string, store.APIToken, error) {
	return "kgw_plaintextplaintextplaintext", store.APIToken{ID: 3, Name: name, Prefix: "kgw_plai"}, nil
}

func (fixedTokens) RevokeAPIToken(int64) error { return nil }

type noopAudit struct{}

func (noopAudit) Record(store.AuditEntry) error { return nil }

// fixedCerts serves one installed and one staged certificate, and a canned
// install outcome, so the SSL page and its result partial render for real.
type fixedCerts struct{}

func (fixedCerts) List() ([]certs.Info, error) {
	return []certs.Info{{FileName: "live.pem", CommonName: "live.cni.net.id", NotAfter: time.Now().Add(90 * 24 * time.Hour)}}, nil
}

func (fixedCerts) ListStaged() ([]certs.Info, error) {
	return []certs.Info{{FileName: "palapacloud.id.pem", CommonName: "*.palapacloud.id", NotAfter: time.Now().Add(90 * 24 * time.Hour)}}, nil
}

func (fixedCerts) Remove(string) (certs.InstallResult, error) {
	return certs.InstallResult{OK: true, Output: "removed"}, nil
}

func (fixedCerts) RemoveStaged(string) error { return nil }

func (fixedCerts) Install(string) (certs.InstallResult, error) {
	return certs.InstallResult{OK: true, Output: "installed"}, nil
}

type fixedSecurity struct{}

func (fixedSecurity) ListSecurityEvents(store.SecurityFilter) ([]store.SecurityEvent, int, error) {
	return []store.SecurityEvent{{
		ID: 1, Rule: "brute_force", Severity: "high", SubjectType: "ip", Subject: "10.0.0.9",
		Count: 12, Status: "open", Evidence: map[string]any{"login_failures": 12},
	}}, 1, nil
}
func (fixedSecurity) GetSecurityEvent(id int64) (store.SecurityEvent, error) {
	return store.SecurityEvent{
		ID: 1, Rule: "brute_force", Severity: "high", SubjectType: "ip", Subject: "10.0.0.9",
		Count: 12, Status: "open", Evidence: map[string]any{"login_failures": 12},
	}, nil
}
func (fixedSecurity) SetSecurityEventStatus(int64, string, string) error { return nil }
func (fixedSecurity) GetIPRisk(ip string) (store.IPRisk, error) {
	return store.IPRisk{IP: ip, Score: 42, State: "suspicious"}, nil
}
func (fixedSecurity) ListTopRisk(n int) ([]store.IPRisk, error) {
	return []store.IPRisk{{IP: "10.0.0.9", Score: 42, State: "suspicious"}}, nil
}
func (fixedSecurity) CreateIncident(store.Incident, []int64) (int64, error) { return 1, nil }
func (fixedSecurity) GetIncident(id int64) (store.Incident, []store.SecurityEvent, []store.IncidentNote, error) {
	return store.Incident{ID: 1, Title: "Serangan Brute Force", Severity: "high", Status: "open", Owner: "admin@cni.net.id"},
		[]store.SecurityEvent{{ID: 1, Rule: "brute_force", Severity: "high", Subject: "10.0.0.9", Count: 12}},
		[]store.IncidentNote{{ID: 1, IncidentID: 1, Author: "admin@cni.net.id", Content: "Analisis awal berjalan"}},
		nil
}
func (fixedSecurity) ListIncidents(store.IncidentFilter) ([]store.Incident, int, error) {
	return []store.Incident{{ID: 1, Title: "Serangan Brute Force", Severity: "high", Status: "open", Owner: "admin@cni.net.id"}}, 1, nil
}
func (fixedSecurity) UpdateIncidentStatus(int64, string, string, string, string) error { return nil }
func (fixedSecurity) AddIncidentNote(int64, string, string) (int64, error)             { return 1, nil }
func (fixedSecurity) LinkEventsToIncident(int64, []int64) error                        { return nil }
func (fixedSecurity) UnlinkEventFromIncident(int64) error                              { return nil }
func (fixedSecurity) CorrelateCandidateEvents(string, string, int) ([]store.SecurityEvent, error) {
	return nil, nil
}

type fixedStats string

func (s fixedStats) ShowStat() (string, error) { return string(s), nil }

const previewStats = `# pxname,svname,status,weight,check_status,last_chk,scur
https_oms,node01,UP,1,L7OK,HTTP status check returned code 200,42
https_oms,node02,DRAIN,1,L7OK,HTTP status check returned code 200,3
https_oms,BACKEND,UP,,,,45
http_oms,node1,UP,1,L7OK,,5
http_oms,node2,UP,1,L7OK,,4
http_oms,node3,DOWN,1,L4CON,Connection refused,0
http_oms,BACKEND,UP,,,,9
`

func realTemplates(t *testing.T) *template.Template {
	t.Helper()
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	return tpl
}

func cachedConfig(t *testing.T, content string) string {
	t.Helper()
	spec := haproxycfg.DefaultCacheSpec()
	spec.Cache = true
	out, err := haproxycfg.SetCache(content, "https_oms", spec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func cacheLog(t *testing.T) string {
	t.Helper()
	at := time.Now().Add(-time.Minute).Format("02/Jan/2006:15:04:05.000")
	path := filepath.Join(t.TempDir(), "haproxy.log")
	line := "10.0.0.1:5000 [" + at + "] https_in~ https_oms/<CACHE> 0/0/0/0/0 200 4096 - - LR-- 2/1/0/0/0 0/0 {oms.cni.net.id} \"GET /assets/app.css HTTP/1.1\"\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPoolPagesRenderWithRealTemplates(t *testing.T) {
	cfgBytes, err := os.ReadFile(filepath.Join("..", "..", "tuning", "haproxy.cfg"))
	if err != nil {
		t.Skip("tuning/haproxy.cfg not available:", err)
	}
	svc := &web.PoolService{
		Config:    fileConfig{string(cfgBytes)},
		Stats:     fixedStats(previewStats),
		Templates: realTemplates(t),
	}

	ps, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ps.Close() })
	pe := &policy.Engine{Repo: ps, Exec: noopExecutor{}, Audit: ps}
	if _, _, err := pe.Submit(policy.Action{Type: policy.BlockIP, Target: "9.9.9.9", Reason: "SQLi burst", Source: "auto:threat_intel"}); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ps.UpsertSecurityEvent(store.SecurityEvent{Fingerprint: "trap-1", Rule: "trap_hit", Severity: "critical", SubjectType: "ip", Subject: "198.51.100.7", FirstSeen: time.Now(), LastSeen: time.Now(), Count: 1, Evidence: map[string]any{"frontend": "fe_oms_public"}, Status: "open"}); err != nil {
		t.Fatal(err)
	}
	if err := ps.UpsertFleetNode("site-b", []byte(`{"node":"site-b","haproxy_up":true,"sessions":7,"backends":[{"name":"https_oms","up":2,"down":0}]}`), time.Now()); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("GET /{$}", &web.DashboardHandler{Stats: fixedStats(previewStats), Templates: realTemplates(t)})
	mux.Handle("GET /fleet", &web.FleetPageHandler{Hub: &fleet.Hub{Repo: ps, Token: "t"}, Enabled: true, Templates: realTemplates(t)})
	fsetup := &web.FleetSetup{Manager: &fleet.Manager{Store: ps}, Templates: realTemplates(t)}
	mux.HandleFunc("GET /fleet/setup", fsetup.Page)
	mux.HandleFunc("POST /fleet/setup/hub", fsetup.EnableHub)
	mux.HandleFunc("POST /fleet/setup/hub/node", fsetup.AddNode)
	mux.Handle("GET /reports/weekly", &web.WeeklyReportHandler{Store: ps, Templates: realTemplates(t)})
	logPath := filepath.Join(t.TempDir(), "haproxy.log")
	if err := os.WriteFile(logPath, []byte("Sep 25 09:00:00 haproxy-cni haproxy[100]: 10.0.0.2:2222 [25/Sep/2026:09:00:00.000] http_in http_oms/node1 0/0/0/1/1 404 200 - - ---- 1/1/0/0/0 0/0 \"GET /missing HTTP/1.1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mux.Handle("GET /logs", &web.LogHandler{Path: logPath, Templates: realTemplates(t), Now: func() time.Time { return time.Date(2026, 9, 25, 9, 10, 0, 0, time.Local) }})
	mux.Handle("GET /ask", &web.CopilotPageHandler{Templates: realTemplates(t), Enabled: true})
	mux.Handle("GET /security/blocked", &web.BlockedPage{Deps: blocked.Deps{Policy: ps, Events: ps}, Templates: realTemplates(t)})
	mux.Handle("POST /api/ai/ask", &web.CopilotAskHandler{
		Provider: cannedProvider{}, Toolbox: &web.CopilotToolbox{Store: ps}, Engine: pe, Audit: ps, Templates: realTemplates(t),
	})
	mux.Handle("GET /policy", &web.PolicyHandler{Engine: pe, Store: ps, Templates: realTemplates(t)})
	mux.Handle("GET /waf", &web.IntegrationsHandler{WAF: cannedWAF{}, Config: waf.DefaultConfig(), Store: ps, Templates: realTemplates(t)})
	mux.Handle("GET /pools", &web.PoolsHandler{PoolService: svc})
	mux.Handle("GET /pools/new", &web.PoolNewFormHandler{PoolService: svc})
	mux.Handle("GET /pools/{name}", &web.PoolDetailHandler{PoolService: svc})
	mux.Handle("GET /pools/{name}/members/{member}/edit", &web.PoolMemberEditForm{PoolService: svc})
	mux.Handle("GET /nodes", &web.NodesHandler{PoolService: svc})
	cached := cachedConfig(t, string(cfgBytes))
	cachePage := &web.CachePage{Service: &web.PoolService{Config: fileConfig{cached}, Templates: realTemplates(t)}, Templates: realTemplates(t), LogPath: cacheLog(t)}
	mux.HandleFunc("GET /cache", cachePage.Page)
	vpnPage := &web.VPNPage{Control: cannedVPN{}, Audit: noopAudit{}, Templates: realTemplates(t)}
	mux.HandleFunc("GET /vpn", vpnPage.Page)
	mux.HandleFunc("POST /api/vpn/add", vpnPage.Add)
	mux.HandleFunc("GET /cache/{pool}/files", cachePage.Files)
	mux.HandleFunc("POST /api/cache/{pool}/preview", cachePage.Preview)
	mux.Handle("POST /api/pools/{name}/members/preview", &web.PoolMemberPreview{PoolService: svc})
	mux.Handle("POST /api/pools/{name}/members/edit/preview", &web.PoolMemberEditPreview{PoolService: svc})
	mux.Handle("POST /api/pools/new/preview", &web.PoolNewPreview{PoolService: svc})
	mux.Handle("GET /config", &web.ConfigHandler{Config: fileConfig{string(cfgBytes)}, Templates: realTemplates(t)})
	sp := func(page string) http.Handler {
		return &web.SettingsPageHandler{Templates: realTemplates(t), Settings: fixedSettings{redis: store.RedisSettings{Host: "10.0.0.5", Port: "6379"}}, Tokens: fixedTokens{}, Page: page}
	}
	mux.Handle("GET /settings", sp("settings"))
	mux.Handle("GET /ai-integrations", sp("integrations"))
	mux.Handle("POST /api/settings/api-tokens", &web.APITokenCreateAction{Store: fixedTokens{}, Audit: noopAudit{}, Templates: realTemplates(t)})
	mux.Handle("GET /login", &auth.LoginHandler{Templates: realTemplates(t)})
	mux.Handle("GET /certs", &web.CertsHandler{Certs: fixedCerts{}, Templates: realTemplates(t)})
	mux.Handle("POST /api/certs/remove", &web.CertRemoveHandler{Remover: fixedCerts{}, Audit: noopAudit{}, Templates: realTemplates(t)})
	mux.Handle("POST /api/certs/install", &web.CertInstallHandler{Installer: fixedCerts{}, Audit: noopAudit{}, Templates: realTemplates(t)})
	mux.Handle("GET /queue", &web.QueueHandler{Store: fixedSettings{}, Templates: realTemplates(t)})
	mux.Handle("GET /secops", &web.SecopsHandler{Store: ps, Templates: realTemplates(t), Blocked: &blocked.Deps{Policy: ps, Events: ps}})
	mux.Handle("GET /security", &web.SecurityHandler{Store: fixedSecurity{}, Templates: realTemplates(t)})
	mux.Handle("GET /security/events/{id}", &web.SecurityEventDetail{Store: fixedSecurity{}, Templates: realTemplates(t)})
	mux.Handle("GET /security/ip/{ip}", &web.SecurityIPHandler{Store: fixedSecurity{}, Templates: realTemplates(t)})
	mux.Handle("GET /incidents", &web.IncidentsHandler{Store: fixedSecurity{}, Templates: realTemplates(t)})
	mux.Handle("GET /incidents/new", &web.IncidentNewHandler{Store: fixedSecurity{}, Templates: realTemplates(t)})
	mux.Handle("GET /incidents/{id}", &web.IncidentDetailHandler{Store: fixedSecurity{}, Templates: realTemplates(t)})

	pages := []struct {
		file, method, target string
		form                 url.Values
		want                 string
	}{
		{"pools.html", http.MethodGet, "/pools", nil, "https_oms"},
		{"pool_tiles", http.MethodGet, "/pools", nil, `id="pool-tiles"`},
		{"pool_rate_limit_tile", http.MethodGet, "/pools", nil, "Batas laju aktif"},
		{"pool_detail.html", http.MethodGet, "/pools/https_oms?node=192.168.200.120", nil, "Tambah anggota"},
		{"nodes.html", http.MethodGet, "/nodes", nil, "192.168.200.108"},
		{"cache.html", http.MethodGet, "/cache", nil, "Kosongkan cache"},
		{"cache_pool", http.MethodGet, "/cache", nil, "Atur https_oms"},
		{"cache_flush_route", http.MethodGet, "/cache", nil, `action="/api/cache-flush"`},
		{"vpn.html", http.MethodGet, "/vpn", nil, "laptop-budi"},
		{"vpn_new.html", http.MethodPost, "/api/vpn/add", url.Values{"name": {"ponsel"}}, "data:image/png;base64,"},
		{"cache_files.html", http.MethodGet, "/cache/https_oms/files", nil, "/assets/app.css"},
		{"cache_preview.html", http.MethodPost, "/api/cache/https_oms/preview",
			url.Values{"cache": {"1"}, "ext": {".css"}, "size": {"16"}, "object": {"512"}, "age": {"3600"}},
			`<details class="cache-config">`},
		{"nodes_health_tile", http.MethodGet, "/nodes", nil, `id="node-healthy"`},
		{"preview.html", http.MethodPost, "/api/pools/https_oms/members/preview",
			url.Values{"name": {"node03"}, "host": {"192.168.200.120"}, "port": {"443"}, "clone_from": {"node01"}},
			"server node03 192.168.200.120:443"},
		{"pool_new.html", http.MethodGet, "/pools/new", nil, "Buat Pool Baru"},
		{"pool_new_preview.html", http.MethodPost, "/api/pools/new/preview",
			url.Values{"pool_name": {"http_wizardtest"}, "name": {"n1"}, "host": {"10.0.0.9"}, "port": {"80"}},
			"backend http_wizardtest"},
		{"pool_edit_form.html", http.MethodGet, "/pools/https_oms/members/node01/edit", nil, "Ubah anggota"},
		{"pool_edit_preview.html", http.MethodPost, "/api/pools/https_oms/members/edit/preview",
			url.Values{"current_name": {"node01"}, "name": {"node01"}, "host": {"192.168.200.108"}, "port": {"443"}, "weight": {"50"}},
			"weight 50"},
		{"config.html", http.MethodGet, "/config", nil, "Restart layanan HAProxy"},
		{"config_settings_redis", http.MethodGet, "/settings", nil, "10.0.0.5"},
		{"config_settings_tokens", http.MethodGet, "/ai-integrations", nil, "n8n-prod"},
		{"settings_has_redis_form", http.MethodGet, "/settings", nil, `id="redis-form"`},
		{"config_still_has_editor", http.MethodGet, "/config", nil, "Restart layanan HAProxy"},
		{"config_lists_backups", http.MethodGet, "/config", nil, "haproxy.cfg.bak-1792045394840025288"},
		{"config_backup_size", http.MethodGet, "/config", nil, "26.3 KiB"},
		{"config_settings_mcp_url", http.MethodGet, "/ai-integrations", nil, "/mcp"},
		{"mcp_tiles", http.MethodGet, "/ai-integrations", nil, `id="mcp-tiles"`},
		{"config_api_tokens_in_mcp_panel", http.MethodGet, "/ai-integrations", nil, `id="api-tokens"`},
		{"report_weekly.html", http.MethodGet, "/reports/weekly", nil, "Laporan Keamanan Mingguan"},
		{"ask.html", http.MethodGet, "/ask", nil, "Tanya Gateway"},
		{"ask_status_pill", http.MethodGet, "/ask", nil, `id="ask-status" class="status-pill ok">AI aktif`},
		{"ask_result.html", http.MethodPost, "/api/ai/ask", url.Values{"question": {"kenapa lambat?"}}, "Linimasa korelasi"},
		{"ask_result_recs", http.MethodPost, "/api/ai/ask", url.Values{"question": {"kenapa lambat?"}}, "203.0.113.77"},
		{"fleet.html", http.MethodGet, "/fleet", nil, "site-b"},
		{"logs_scope_form", http.MethodGet, "/logs?range=24h", nil, `name="range" value="24h"`},
		{"logs_4xx_tile", http.MethodGet, "/logs", nil, `id="log-4xx"`},
		{"fleet_tiles", http.MethodGet, "/fleet", nil, `id="fleet-tiles"`},
		{"fleet_setup.html", http.MethodGet, "/fleet/setup", nil, "Langkah 1"},
		{"fleet_setup_hub", http.MethodPost, "/fleet/setup/hub", url.Values{"hub_url": {"https://hub.example:9443"}}, "Tambah node"},
		{"fleet_setup_code", http.MethodPost, "/fleet/setup/hub/node", url.Values{"node_name": {"site-z"}}, `id="fleet-code"`},
		{"policy.html", http.MethodGet, "/policy", nil, "Kill switch"},
		{"waf.html", http.MethodGet, "/waf", nil, "<h1>WAF</h1>"},
		{"integrations_status", http.MethodGet, "/waf", nil, "OWASP_CRS 4.25.0"},
		{"waf_tiles", http.MethodGet, "/waf", nil, `id="waf-tiles"`},
		{"waf_tiles_hitrate", http.MethodGet, "/waf", nil, "Diblokir (2.00%)"},
		{"integrations_snippet", http.MethodGet, "/waf", nil, "filter spoe engine waf"},
		{"policy_pending_is_a_pointer", http.MethodGet, "/policy", nil, "usulan menunggu keputusan."},
		{"secops_bulk_form", http.MethodGet, "/secops", nil, `action="/api/policy/bulk"`},
		{"secops_select_all", http.MethodGet, "/secops", nil, `data-select-all="id"`},
		{"policy_modes", http.MethodGet, "/policy", nil, `name="mode_block_ip"`},
		{"api_token_result.html", http.MethodPost, "/api/settings/api-tokens", url.Values{"name": {"claude-code"}}, "kgw_plaintextplaintextplaintext"},
		{"login.html", http.MethodGet, "/login", nil, `href="/auth/login"`},
		{"certs.html", http.MethodGet, "/certs", nil, "palapacloud.id.pem"},
		{"certs_expiry_tile", http.MethodGet, "/certs", nil, `id="cert-expired"`},
		{"certs_remove_live", http.MethodGet, "/certs", nil, "/api/certs/remove"},
		{"cert_remove_result.html", http.MethodPost, "/api/certs/remove", url.Values{"filename": {"old.pem"}, "scope": {"live"}}, "Berhasil diterapkan."},
		{"cert_remove_staged_result.html", http.MethodPost, "/api/certs/remove", url.Values{"filename": {"palapacloud.id.pem"}, "scope": {"staged"}}, "Berhasil diterapkan."},
		{"cert_install_result.html", http.MethodPost, "/api/certs/install", url.Values{"filename": {"palapacloud.id.pem"}}, "Berhasil diterapkan."},
		{"queue.html", http.MethodGet, "/queue", nil, "belum dikonfigurasi"},
		{"secops.html", http.MethodGet, "/secops", nil, "Aksi menunggu persetujuan"},
		{"nav_group_pantau", http.MethodGet, "/secops", nil, `>Pantau</div>`},
		{"nav_group_situs", http.MethodGet, "/secops", nil, `>Situs</div>`},
		{"nav_group_keamanan", http.MethodGet, "/secops", nil, `>Keamanan</div>`},
		{"nav_group_sistem", http.MethodGet, "/secops", nil, `>Sistem</div>`},
		{"secops_attacks_per_frontend", http.MethodGet, "/secops", nil, "fe_oms_public"},
		{"secops_other_blocks", http.MethodGet, "/secops?tab=blocked", nil, "198.51.100.7"},
		{"secops_security_trend", http.MethodGet, "/secops", nil, `id="security-trend"`},
		{"secops_tiles", http.MethodGet, "/secops", nil, `class="stat-tile"`},
		{"policy_summary_panel", http.MethodGet, "/policy", nil, "Ringkasan kebijakan"},
		{"policy_tabs", http.MethodGet, "/policy", nil, `href="#riwayat"`},
		{"secops_events_tile", http.MethodGet, "/secops", nil, "Kejadian 24 jam"},
		{"secops_trend_legend", http.MethodGet, "/secops", nil, `class="chart-legend"`},
		{"secops_recent_alerts", http.MethodGet, "/secops", nil, `id="recent-alerts"`},
		{"theme_default_dark", http.MethodGet, "/secops", nil, `getItem("gateway_theme") || "dark"`},
		{"theme_light_selector", http.MethodGet, "/secops", nil, `/static/app.css?v=`},
		{"header_account_menu", http.MethodGet, "/secops", nil, `class="user-card"`},
		{"autorules_tab", http.MethodGet, "/secops", nil, `>Aturan otomatis</a>`},
		{"waf_crumbs", http.MethodGet, "/waf", nil, `class="crumbs"`},
		{"header_no_badge_without_probe", http.MethodGet, "/secops", nil, "app-header"},
		{"nav_blocked_link", http.MethodGet, "/secops", nil, `href="/security/blocked"`},
		{"secops_pending_target", http.MethodGet, "/secops", nil, "9.9.9.9"},
		{"secops_tabs_on_security", http.MethodGet, "/security", nil, `href="/secops"`},
		{"secops_tabs_on_event", http.MethodGet, "/security/events/1", nil, `class="sec-tabs"`},
		{"secops_tabs_on_incident", http.MethodGet, "/incidents/1", nil, `class="sec-tabs"`},
		{"security.html", http.MethodGet, "/security", nil, "10.0.0.9"},
		{"security_event.html", http.MethodGet, "/security/events/1", nil, "brute_force"},
		{"security_ip.html", http.MethodGet, "/security/ip/10.0.0.9", nil, "10.0.0.9"},
		{"incidents.html", http.MethodGet, "/incidents", nil, "Serangan Brute Force"},
		{"incident_tiles", http.MethodGet, "/incidents", nil, `id="incident-tiles"`},
		{"incident_new.html", http.MethodGet, "/incidents/new", nil, "Buat Insiden Baru"},
		{"incident_detail.html", http.MethodGet, "/incidents/1", nil, "Serangan Brute Force"},
		{"blocked.html", http.MethodGet, "/security/blocked", nil, "IP Diblok"},
	}
	for _, p := range pages {
		var req *http.Request
		if p.form != nil {
			req = httptest.NewRequest(p.method, p.target, strings.NewReader(p.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req = httptest.NewRequest(p.method, p.target, nil)
		}
		req = req.WithContext(auth.WithUser(req.Context(),
			store.User{Email: "admin@cni.net.id", Role: store.RolePlatformAdmin}, store.Session{CSRFToken: "t"}))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, p.want) {
			t.Errorf("%s: code=%d, want %q in body:\n%s", p.target, rec.Code, p.want, body)
		}
		if dir := os.Getenv("PREVIEW_DIR"); dir != "" {
			_ = os.MkdirAll(dir, 0o755)
			_ = os.WriteFile(filepath.Join(dir, p.file), []byte(body), 0o644)
		}
	}
}

// cannedVPN is a running tunnel with one device that has connected.
type cannedVPN struct{}

func (cannedVPN) Status() (vpn.Status, error) {
	return vpn.Status{Running: true, ServerPublicKey: "q1o6s6o3m0n8sQm3Y0m6o6o3m0n8sQm3Y0m6o6o3m0k=", Endpoint: "103.31.159.8", Port: 51820, ServerIP: "10.77.1.1",
		Peers: []vpn.DeviceStatus{{Peer: vpn.Peer{Name: "laptop-budi", IP: "10.77.1.2", CreatedBy: "admin@cni.net.id"},
			PeerStatus: vpn.PeerStatus{LastHandshake: time.Now(), RxBytes: 5 << 20, TxBytes: 9 << 20}}}}, nil
}
func (cannedVPN) Add(name, pub, _ string) (vpn.Peer, error) {
	return vpn.Peer{Name: name, PublicKey: pub, IP: "10.77.1.3"}, nil
}
func (cannedVPN) Remove(string) error { return nil }

// cannedWAF is a reachable agent with one rule set and some traffic.
type cannedWAF struct{}

func (cannedWAF) Status(context.Context) waf.Status {
	return waf.Status{Reachable: true, Healthy: true, Requests: 200, Denied: 4,
		Rulesets: []waf.Ruleset{{Application: "main", Name: "OWASP_CRS", Version: "4.25.0"}}}
}

// TestLayout_CommandCenterComponents pins the shared component classes the
// command center pages rely on. They must exist in the stylesheet, not only
// in markup, so a page can use them without inline styles.
func TestLayout_CommandCenterComponents(t *testing.T) {
	raw, err := os.ReadFile("static/app.css")
	if err != nil {
		t.Fatalf("read app.css: %v", err)
	}
	css := string(raw)
	for _, sel := range []string{
		".stat-icon",
		".pill-tabs",
		".pill-tab",
		".pill-tab.current",
		".status-pill.ok",
		".status-pill.warn",
		".status-pill.bad",
		".status-pill.info",
		".switch",
		"text-transform: uppercase",
	} {
		if !strings.Contains(css, sel) {
			t.Errorf("app.css missing %q", sel)
		}
	}
}
