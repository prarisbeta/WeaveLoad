// Command haproxy-gui serves the web management UI for the haproxy-cni
// load balancer: live dashboard, runtime server control, config editor with
// validate/apply/rollback, SSL certificate inventory, and ACL/map
// management, all behind OMS CNI SSO login with role-based access and a
// full audit trail.
package main

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"haproxy-gui/internal/actionlink"
	"haproxy-gui/internal/anomaly"
	"haproxy-gui/internal/appconfig"
	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/blockproof"
	"haproxy-gui/internal/canary"
	"haproxy-gui/internal/certs"
	"haproxy-gui/internal/cfgfile"
	"haproxy-gui/internal/fleet"
	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/license"
	"haproxy-gui/internal/notify"
	"haproxy-gui/internal/omsdir"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/ratelimitqueue"
	"haproxy-gui/internal/redisping"
	"haproxy-gui/internal/retention"
	"haproxy-gui/internal/rollup"
	"haproxy-gui/internal/runtime"
	"haproxy-gui/internal/security"
	"haproxy-gui/internal/security/cluster"
	"haproxy-gui/internal/security/crawler"
	"haproxy-gui/internal/signals"
	"haproxy-gui/internal/stats"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/sysinfo"
	"haproxy-gui/internal/threatintel"
	"haproxy-gui/internal/waf"
	"haproxy-gui/internal/web"
)

//go:embed templates/*.html
var templatesFS embed.FS

// blocklistPath is the HAProxy map file the Policy Engine adds blocked IPs to
// (the same "Blocklist IP" list the ACL page manages).
const blocklistPath = "/etc/haproxy/maps/blocklist_ip.lst"

// allowlistPath is the "Allowlist IP" list HAProxy exempts from its limits and
// blocks. The detectors and the Policy Engine honour it too.
const allowlistPath = "/etc/haproxy/maps/allowlist_ip.lst"

// newIntelService builds the threat-intelligence service from the environment,
// or returns nil when neither blocklist feeds nor an AbuseIPDB key are set, so
// a default install makes no outbound calls.
//
//	KONSOLGW_INTEL_FEEDS=spamhaus_drop,tor_exit,et_compromised
//	KONSOLGW_ABUSEIPDB_KEY=...   KONSOLGW_ABUSEIPDB_DAILY_LIMIT=900
func newIntelService(s *store.Store) *threatintel.Service {
	feeds, unknown := threatintel.FeedsFromNames(strings.Split(os.Getenv("KONSOLGW_INTEL_FEEDS"), ","))
	for _, u := range unknown {
		log.Printf("threat intel: ignoring unknown feed %q (known: spamhaus_drop, tor_exit, et_compromised)", u)
	}
	key := os.Getenv("KONSOLGW_ABUSEIPDB_KEY")
	if len(feeds) == 0 && key == "" {
		return nil
	}
	limit, _ := strconv.Atoi(os.Getenv("KONSOLGW_ABUSEIPDB_DAILY_LIMIT"))
	log.Printf("threat intel enabled: %d feed(s), abuseipdb=%v", len(feeds), key != "")
	return &threatintel.Service{Feeds: feeds, Store: s, AbuseKey: key, AbuseDailyLimit: limit}
}

// startGeoIP opens the offline GeoIP databases and keeps them current until
// ctx ends, or returns nil when none is configured, so a default install
// makes no outbound calls.
//
//	KONSOLGW_GEOIP=dbip   download DB-IP Lite country + ASN monthly into
//	                      KONSOLGW_GEOIP_DIR (default /var/lib/haproxy-gui/geoip)
//	KONSOLGW_GEOIP_COUNTRY_DB=/path/GeoLite2-Country.mmdb
//	KONSOLGW_GEOIP_ASN_DB=/path/GeoLite2-ASN.mmdb   (files kept current by
//	                      e.g. geoipupdate; re-read when they change)
func startGeoIP(ctx context.Context) *geoip.Locator {
	countryPath, asnPath := os.Getenv("KONSOLGW_GEOIP_COUNTRY_DB"), os.Getenv("KONSOLGW_GEOIP_ASN_DB")
	switch mode := strings.ToLower(strings.TrimSpace(os.Getenv("KONSOLGW_GEOIP"))); {
	case mode == "dbip":
		u := &geoip.DBIPUpdater{Dir: getenv("KONSOLGW_GEOIP_DIR", "/var/lib/haproxy-gui/geoip")}
		countryPath, asnPath = u.Paths()
		loc := geoip.Open(countryPath, asnPath)
		go u.Run(ctx, loc, 24*time.Hour)
		log.Printf("geoip enabled: DB-IP Lite in %s, checked daily", u.Dir)
		return loc
	case mode != "":
		log.Printf("geoip: ignoring unknown KONSOLGW_GEOIP=%q (known: dbip)", mode)
	}
	if countryPath == "" && asnPath == "" {
		return nil
	}
	loc := geoip.Open(countryPath, asnPath)
	go geoip.WatchFiles(ctx, loc, time.Hour)
	log.Printf("geoip enabled: country=%q asn=%q", countryPath, asnPath)
	return loc
}

// wafSetup reads the WAF integration from the environment, or returns a
// disabled config so a default install reads nothing and calls nothing.
//
//	KONSOLGW_WAF=0                       turn the integration off (on by default where licensed)
//	KONSOLGW_WAF_METRICS_URL=http://127.0.0.1:9101   coraza-spoa --metrics-addr
//	KONSOLGW_WAF_LOG=/var/log/coraza-spoa/coraza.log  its JSON log
//	KONSOLGW_WAF_APP=main                application name used in HAProxy
//	KONSOLGW_WAF_BIND=127.0.0.1:9000     the agent's SPOA address
func wafSetup(allowed bool) waf.Config {
	c := waf.DefaultConfig()
	c.MetricsURL = getenv("KONSOLGW_WAF_METRICS_URL", c.MetricsURL)
	c.LogPath = getenv("KONSOLGW_WAF_LOG", c.LogPath)
	c.App = getenv("KONSOLGW_WAF_APP", c.App)
	c.Bind = getenv("KONSOLGW_WAF_BIND", c.Bind)
	// On whenever the licence allows it: the page shows what is missing and
	// connects everything from the GUI. Only an explicit off turns it off.
	switch strings.ToLower(strings.TrimSpace(os.Getenv("KONSOLGW_WAF"))) {
	case "0", "false", "off", "no":
	default:
		c.Enabled = allowed
	}
	return c
}

// newFleetAgent returns the agent that reports this gateway's state to a hub,
// or nil unless KONSOLGW_FLEET_HUB_URL, KONSOLGW_FLEET_TOKEN and
// KONSOLGW_NODE_NAME are all set. The hub URL must be https.
func newFleetAgent(s *store.Store, rt *runtime.Client, pe *policy.Engine) *fleet.Agent {
	hub, tok, name := os.Getenv("KONSOLGW_FLEET_HUB_URL"), os.Getenv("KONSOLGW_FLEET_TOKEN"), os.Getenv("KONSOLGW_NODE_NAME")
	if hub == "" || tok == "" || name == "" {
		return nil
	}
	if !strings.HasPrefix(hub, "https://") {
		log.Printf("fleet agent disabled: KONSOLGW_FLEET_HUB_URL must start with https://")
		return nil
	}
	log.Printf("fleet agent enabled: reporting as %q", name)
	collect := fleetCollector(s, rt, pe)
	return &fleet.Agent{HubURL: hub, Token: tok, Collect: func(ctx context.Context) fleet.Report { return collect(ctx, name) }}
}

// fleetCollector builds the status report this gateway sends to a hub.
func fleetCollector(s *store.Store, rt *runtime.Client, pe *policy.Engine) func(ctx context.Context, name string) fleet.Report {
	return func(ctx context.Context, name string) fleet.Report {
		rep := fleet.Report{Node: name, Version: version, KillSwitch: pe.Config().KillSwitch}
		if raw, err := rt.ShowStat(); err == nil {
			if snap, err := stats.Parse(raw); err == nil {
				rep.HAProxyUp, rep.Sessions = true, snap.Summary().Sessions
				for _, be := range snap.Backends {
					h := fleet.BackendHealth{Name: be.Name}
					for _, sv := range be.Servers {
						switch {
						case sv.Up():
							h.Up++
						case sv.Down():
							h.Down++
						}
					}
					rep.Backends = append(rep.Backends, h)
				}
			}
		}
		if risks, err := s.ListTopRisk(500); err == nil {
			for _, r := range risks {
				if r.State == "high_risk" {
					rep.HighRiskIPs++
				}
			}
		}
		_, rep.OpenEvents, _ = s.ListSecurityEvents(store.SecurityFilter{Status: "open", Limit: 1})
		_, rep.OpenIncident, _ = s.ListIncidents(store.IncidentFilter{Status: "open", Limit: 1})
		return rep
	}
}

// version and licensePublicKey are stamped at build time with
// -ldflags "-X main.version=... -X main.licensePublicKey=...".
var (
	version          = "dev"
	licensePublicKey = ""
)

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// newNotifier builds the alert notifier from the environment, or returns nil
// when no channel is configured (a nil *Notifier ignores every Notify call).
//
//	KONSOLGW_NOTIFY_WEBHOOK_URL                      generic JSON webhook, {"text": "..."}
//	KONSOLGW_NOTIFY_TELEGRAM_TOKEN / _CHAT_ID        Telegram bot
//	KONSOLGW_NOTIFY_NOTIFGW_URL / _APIKEY / _RECIPIENTS / _CREATED_BY
//	                                                 notifgw.cni.net.id; recipients comma-separated
//	KONSOLGW_NOTIFY_MIN_SEVERITY=high                low|medium|high|critical
//	KONSOLGW_NOTIFY_WINDOW_SECONDS=300               digest window
func newNotifier() *notify.Notifier {
	var chans []notify.Channel
	if u := os.Getenv("KONSOLGW_NOTIFY_WEBHOOK_URL"); u != "" {
		chans = append(chans, &notify.Webhook{URL: u})
	}
	if tok, chat := os.Getenv("KONSOLGW_NOTIFY_TELEGRAM_TOKEN"), os.Getenv("KONSOLGW_NOTIFY_TELEGRAM_CHAT_ID"); tok != "" && chat != "" {
		chans = append(chans, &notify.Telegram{Token: tok, ChatID: chat})
	}
	if key, rcpt := os.Getenv("KONSOLGW_NOTIFY_NOTIFGW_APIKEY"), os.Getenv("KONSOLGW_NOTIFY_NOTIFGW_RECIPIENTS"); key != "" && rcpt != "" {
		base := getenv("KONSOLGW_NOTIFY_NOTIFGW_URL", "http://notifgw.cni.net.id")
		chans = append(chans, &notify.NotifGW{
			BaseURL: base, APIKey: key, Recipients: strings.Split(rcpt, ","),
			CreatedBy: getenv("KONSOLGW_NOTIFY_NOTIFGW_CREATED_BY", "haproxy-gui"),
		})
	}
	if len(chans) == 0 {
		return nil
	}
	secs, _ := strconv.Atoi(os.Getenv("KONSOLGW_NOTIFY_WINDOW_SECONDS"))
	host, _ := os.Hostname()
	log.Printf("notifications enabled: %d channel(s)", len(chans))
	return &notify.Notifier{
		Channels: chans, MinSeverity: os.Getenv("KONSOLGW_NOTIFY_MIN_SEVERITY"),
		Window: time.Duration(secs) * time.Second, Hostname: host,
	}
}

// notifierOrNil avoids handing the Runner an interface that wraps a nil pointer.
func notifierOrNil(n *notify.Notifier) security.Notifier {
	if n == nil {
		return nil
	}
	return n
}

// intelOrNil avoids handing the Runner an interface that wraps a nil pointer.
func intelOrNil(s *threatintel.Service) security.IntelLookup {
	if s == nil {
		return nil
	}
	return s
}

// expirePolicyPeriodically undoes policy actions whose TTL has ended.
func expirePolicyPeriodically(ctx context.Context, e *policy.Engine) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := e.ExpireDue(); err != nil {
				log.Printf("policy expire: %v", err)
			} else if n > 0 {
				log.Printf("policy: reverted %d expired action(s)", n)
			}
			if n, err := e.LapseStale(); err != nil {
				log.Printf("policy lapse: %v", err)
			} else if n > 0 {
				log.Printf("policy: %d proposal(s) lapsed without a decision", n)
			}
		}
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "fwplan" {
		os.Exit(runFwPlan(os.Args[2:], os.Stdout, os.Stderr))
	}
	if err := run(); err != nil {
		log.Fatalf("fatal error starting haproxy-gui: %v", err)
	}
}

func run() error {
	cfg, err := appconfig.Load()
	if err != nil {
		return err
	}

	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		return err
	}

	s, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer s.Close()

	rt := runtime.New(cfg.HAProxySocket)
	health := sysinfo.NewHistory(sysinfo.NewSampler(), 60) // 15 minutes
	go health.Run(context.Background(), 15*time.Second)
	hostname, _ := os.Hostname()
	web.SetShell(web.ShellSource{Version: version, Sites: web.NewSiteList("", "", time.Now).List, Host: hostname, Health: health.Points})
	web.SetChromeProbe(web.NewChromeProbe(rt, s, 5*time.Second, time.Now))

	cf := cfgfile.New(cfg.HAProxyCfg)
	cf.BackupDir = cfg.BackupDir
	cf.HAProxyBin = cfg.HAProxyBin
	cf.StagingDir = cfg.StagingDir
	cf.ApplyScript = cfg.ApplyScript
	cf.RestartScript = cfg.RestartScript
	cf.SudoBin = cfg.SudoBin
	cfgfile.EnsureDefaultMapFiles()

	certStore := certs.New(cfg.SSLDir)
	certStore.StagingDir = cfg.StagingDir
	certStore.InstallScript = cfg.CertScript
	certStore.RemoveScript = cfg.CertRemoveScript
	certStore.SudoBin = cfg.SudoBin
	dirClient := omsdir.New(cfg.OMSDirBaseURL, cfg.OMSDirClientID, cfg.OMSDirClientSecret)
	sysSampler := sysinfo.NewSampler()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	provider, err := auth.NewProvider(ctx, auth.Config{
		IssuerURL:    cfg.OIDCIssuerURL,
		ClientID:     cfg.OIDCClientID,
		ClientSecret: cfg.OIDCClientSecret,
		RedirectURL:  cfg.OIDCRedirectURL,
		CookieSecure: cfg.CookieSecure,
	})
	cancel()
	if err != nil {
		return err
	}

	fileAllowlist := security.NewFileAllowlist(allowlistPath)
	executor := &policy.HAProxyExecutor{ACL: rt, Servers: rt, BlocklistPath: blocklistPath}
	policyEngine := &policy.Engine{
		Repo:        s,
		Exec:        executor,
		Audit:       s,
		Allowlisted: fileAllowlist.Contains,
	}

	notifier := newNotifier()
	notifyCtx, stopNotify := context.WithCancel(context.Background())
	defer stopNotify()
	if notifier != nil {
		go notifier.Run(notifyCtx)
		go notifier.RunDaily(notifyCtx, 8, time.Local, dailyStats(s))
	}

	// One hub turns detections, policy outcomes and canary rollbacks into
	// linked alerts, notifications and (for automatic blocks) incidents.
	hub := &signals.Hub{Store: s}
	if notifier != nil { // a nil *Notifier in the interface would not compare equal to nil
		hub.Notifier = notifier
	}
	policyEngine.Observer = hub

	// Tests that blocked addresses are really refused by the running HAProxy.
	prover := &blockproof.Prover{
		Config: cf.Active, Targets: blocklistTargets, Frontends: web.BlocklistFrontends,
		ACL: rt, Store: s, Blocklist: blocklistPath, Allowlist: allowlistPath,
		Raise: hub.Raise, LogPath: cfg.LogPath,
	}
	executor.BlocklistChanged = prover.Changed

	canaryWatcher := &canary.Watcher{
		Window: policyEngine.CanaryWindow,
		NewSource: func() (canary.LogSource, error) {
			return haproxylog.NewTailerAtEnd(cfg.LogPath)
		},
		Rollback: func(prev string) error {
			draft, err := cf.SaveDraft("canary-rollback", prev)
			if err != nil {
				return err
			}
			res, err := cf.Apply(draft)
			if err != nil {
				return err
			}
			if !res.OK {
				return fmt.Errorf("apply helper refused the previous config: %s", res.Output)
			}
			return nil
		},
		Alert: hub.Raise,
		Audit: s,
	}

	retentionCtx, stopRetention := context.WithCancel(context.Background())
	defer stopRetention()

	// Features above Community stay off unless the licence includes them; a
	// development build (no compiled-in key) enables everything.
	gate := license.Load(licensePublicKey, getenv("KONSOLGW_LICENSE_FILE", "/etc/haproxy-gui/license.key"), time.Now())
	log.Printf("edition: %s", gate.Describe())
	policyEngine.Allow = gate.Allows

	fleetHub := &fleet.Hub{Repo: s}
	var fleetMgr *fleet.Manager
	var fleetCollect func(context.Context, string) fleet.Report
	if gate.Allows("fleet") {
		fleetHub.Token = os.Getenv("KONSOLGW_FLEET_TOKEN")
		if agent := newFleetAgent(s, rt, policyEngine); agent != nil {
			go agent.Run(retentionCtx, time.Minute, log.Printf)
		}
		// The setup wizard stores its choice in the database, so it works
		// without editing the env file or restarting.
		fleetMgr = &fleet.Manager{Store: s}
		fleetCollect = fleetCollector(s, rt, policyEngine)
		fleetHub.Active, fleetHub.Verify = fleetMgr.HubActive, fleetMgr.VerifyToken
		go fleetMgr.RunAgent(retentionCtx, time.Minute, fleetCollect, log.Printf)
	}

	var intel *threatintel.Service
	if gate.Allows("intel_feeds") {
		intel = newIntelService(s)
	}
	intelCtx, stopIntel := context.WithCancel(context.Background())
	defer stopIntel()
	if intel != nil {
		go intel.Run(intelCtx, 6*time.Hour)
	}
	geo := startGeoIP(intelCtx)
	collector := &rollup.Collector{LogPath: cfg.LogPath, Store: s, Frontends: web.BlocklistFrontends, Sites: web.NewSiteList("", "", time.Now).List}
	if geo != nil { // a nil *Locator in the interface would not compare equal to nil
		collector.Geo = geo
	}
	go collector.Run(intelCtx)
	defer geo.Close()

	wafConfig := wafSetup(gate.Allows("waf"))
	var wafClient *waf.Client
	if wafConfig.Enabled {
		wafClient = &waf.Client{MetricsURL: wafConfig.MetricsURL}
		log.Printf("waf enabled: metrics %s, log %s", wafConfig.MetricsURL, wafConfig.LogPath)
	}

	whitelist := security.NewWhitelist(s)
	if err := whitelist.Load(); err != nil {
		log.Printf("security whitelist: %v", err)
	}

	mux := buildRoutes(routeDeps{
		whitelist:        whitelist,
		gate:             gate,
		fleetHub:         fleetHub,
		fleetMgr:         fleetMgr,
		fleetCollect:     fleetCollect,
		intel:            intel,
		geo:              geo,
		background:       intelCtx,
		wafClient:        wafClient,
		wafConfig:        wafConfig,
		wafControl:       &waf.Control{Script: "/usr/local/sbin/haproxy-gui-waf", SudoBin: cfg.SudoBin},
		policy:           policyEngine,
		actionLinks:      &actionlink.Links{Store: s},
		canary:           canaryWatcher,
		templates:        tpl,
		store:            s,
		runtime:          rt,
		cfgfile:          cf,
		certs:            certStore,
		provider:         provider,
		prover:           prover,
		blocklistChanged: prover.Changed,
		dir:              dirClient,
		sys:              sysSampler,
		cfg:              cfg,
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	sweeper := &retention.Sweeper{Store: s, Backups: cf, Policy: retention.DefaultPolicy()}
	go sweeper.Run(retentionCtx, time.Hour)
	go expirePolicyPeriodically(retentionCtx, policyEngine)
	go prover.Run(retentionCtx, 10*time.Minute)
	go pushRateLimitEventsPeriodically(s, cf, cfg.LogPath)
	if err := runSecurityEnginePeriodically(s, cfg.LogPath, policyEngine, intel, notifier, hub, gate.Allows("anomaly"), wafConfig, whitelist, fileAllowlist, geo); err != nil {
		log.Printf("security engine disabled: %v", err)
	}

	log.Printf("haproxy-gui listening on %s", cfg.ListenAddr)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			return err
		}
	case <-sigCh:
		log.Print("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
	return nil
}

// rateLimitBlockStatus is the HTTP status haproxycfg.SetRateLimit's block
// always answers with (both "deny" and "tarpit" actions use it), so it's
// what identifies a rate-limit rejection in the access log.
const rateLimitBlockStatus = 429

// pushRateLimitEventsPeriodically is the "Queue" a Redis connection saved on
// the Settings page is for: every tick, it checks which pools currently
// have a rate limit configured, scans the access log for rejections against
// them since the last tick, and pushes each as a JSON event onto a Redis
// list (ratelimitqueue.QueueKey) for something downstream to consume.
// Entirely best-effort — Redis unset/unreachable or the log being
// momentarily unavailable just skips this tick, never crashes the app.
func pushRateLimitEventsPeriodically(s *store.Store, cf *cfgfile.Store, logPath string) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	// Start from now: a restart must not push the whole day's rejections again.
	since := time.Now()
	for range t.C {
		rs, err := s.GetRedisSettings()
		if err != nil || rs.Host == "" {
			continue // feature not configured, or settings unreadable this tick
		}
		content, err := cf.Active()
		if err != nil {
			continue
		}
		limited := map[string]bool{}
		for _, p := range haproxycfg.Parse(content).Pools {
			if p.RateLimit != nil {
				limited[p.Name] = true
			}
		}
		events, newest, err := ratelimitqueue.Extract(logPath, since, limited, rateLimitBlockStatus)
		if err != nil {
			log.Printf("scan access log for rate-limit events: %v", err)
			continue
		}
		since = newest
		if len(events) == 0 {
			continue
		}
		opts := redisping.Options{Host: rs.Host, Port: rs.Port, Password: rs.Password, DB: rs.DB, TLS: rs.TLS}
		if _, err := ratelimitqueue.Publish(redisQueue{opts}, events); err != nil {
			log.Printf("push rate-limit events to redis: %v", err)
		}
	}
}

// redisQueue adapts redisping to ratelimitqueue.Pusher.
type redisQueue struct{ opts redisping.Options }

func (q redisQueue) Push(key, value string) error { return redisping.Push(q.opts, key, value) }
func (q redisQueue) Trim(key string, start, stop int) error {
	return redisping.LTrim(q.opts, key, start, stop)
}

// runSecurityEnginePeriodically starts the internal/security Runner on a
// background ticker, scanning newly appended access-log lines for the
// brute-force/scan/abuse patterns in internal/security's detectors. It
// starts the tailer at the current end of the log — a process restart never
// replays the whole day's traffic — and publishing to Redis for at-risk IPs
// reuses whatever Redis connection the Settings page has configured for the
// rate-limit queue, read fresh on every tick so a later configuration
// change takes effect without a restart.
// wafSources tails the agent's JSON log when the integration is on. A log
// that does not exist yet (agent not installed) just yields no detections:
// the tailer starts when the file appears.
func wafSources(c waf.Config) []security.Source {
	if !c.Enabled {
		return nil
	}
	return []security.Source{&waf.Collector{Tail: &lazyTail{path: c.LogPath}}}
}

// lazyTail opens the log at its current end the first time it exists, so a
// WAF installed after the gateway is picked up without a restart and an old
// log is not replayed.
type lazyTail struct {
	path string
	t    *haproxylog.Tailer
}

func (l *lazyTail) ReadNewRaw() ([]string, error) {
	if l.t == nil {
		t, err := haproxylog.NewTailerAtEnd(l.path)
		if err != nil {
			return nil, nil // not there yet
		}
		l.t = t
	}
	return l.t.ReadNewRaw()
}

func runSecurityEnginePeriodically(s *store.Store, logPath string, pe *policy.Engine, intel *threatintel.Service, nf *notify.Notifier, hub *signals.Hub, withAnomaly bool, wafConfig waf.Config, whitelist *security.Whitelist, allowlist *security.FileAllowlist, geo *geoip.Locator) error {
	tailer, err := haproxylog.NewTailerAtEnd(logPath)
	if err != nil {
		return err
	}
	var tracker *anomaly.Tracker // nil: the licence does not include seasonal anomaly detection
	if withAnomaly {
		tracker = anomaly.NewTracker(anomaly.DefaultConfig(), s)
	}
	r := &security.Runner{
		Store:     s,
		Engine:    security.NewEngine(security.DefaultThresholds()),
		Tailer:    tailer,
		Policy:    pe,
		Intel:     intelOrNil(intel),
		Notifier:  notifierOrNil(nf),
		Signals:   hub,
		Anomaly:   tracker,
		Whitelist: whitelist,
		Allowlist: allowlist,
		Cluster:   cluster.New(cluster.DefaultConfig()),
		Crawlers:  &crawler.Verifier{Resolver: crawler.SystemResolver{}},
		Links:     &actionlink.Links{Store: s},
		PublicURL: strings.TrimRight(os.Getenv("KONSOLGW_PUBLIC_URL"), "/"),
		Geo:       geo,
		Sources:   wafSources(wafConfig),
		RedisOpts: func() (redisping.Options, bool) {
			rs, err := s.GetRedisSettings()
			if err != nil || rs.Host == "" {
				return redisping.Options{}, false
			}
			return redisping.Options{Host: rs.Host, Port: rs.Port, Password: rs.Password, DB: rs.DB, TLS: rs.TLS}, true
		},
	}
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for range t.C {
			if err := r.Tick(); err != nil {
				log.Printf("security engine tick: %v", err)
			}
		}
	}()
	return nil
}

// dailyStats reads the figures for the once-a-day summary. A failed read
// leaves that figure at zero rather than stopping the summary.
func dailyStats(s *store.Store) func() notify.SummaryStats {
	return func() notify.SummaryStats {
		now := time.Now()
		since := now.Add(-24 * time.Hour)
		var out notify.SummaryStats
		if _, total, err := s.ListSecurityEvents(store.SecurityFilter{Since: since, Limit: 1}); err == nil {
			out.Attacks = total
		}
		if _, clusters, err := s.ListSecurityEvents(store.SecurityFilter{Rule: "cluster_attack", Since: since, Limit: 1}); err == nil {
			out.Clusters = clusters
		}
		if execd, err := s.ListPolicyActions("executed", 500); err == nil {
			for _, a := range execd {
				if a.ExpiresAt != nil && a.ExpiresAt.After(now) {
					out.Blocked++
				}
			}
		}
		if pending, err := s.ListPolicyActions("pending", 500); err == nil {
			out.Pending = len(pending)
		}
		return out
	}
}
