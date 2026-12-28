# GUI Shell Stage 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every Konsol Gateway page uses the new shell (menu, header, domain picker, time range, tokens, font), and the Traffic page shows real figures.

**Architecture:** The menu becomes Go data in `internal/web`; `NewChrome` keeps its signature and picks up shell data (sites, health, version) from a package-level source, like the existing chrome probe. CSS moves to `static/app.css`. Per-domain and per-range traffic figures come from a new one-pass, cached scan of the access log.

**Tech Stack:** Go `html/template`, plain CSS, small vanilla JS, server-rendered SVG. No new Go modules.

**Spec:** `docs/superpowers/specs/2026-12-28-gui-kerangka-baru-design.md`

## Global Constraints

- `haproxy.cfg` and map files are never written by this work.
- No new JavaScript framework, no CDN, no new `style=` attribute; all colour through CSS tokens.
- Dark theme stays the default; a theme saved in `gateway_theme` wins.
- No route, permission or feature is removed. Route permission checks do not change except the new `/domains` and `/search`.
- No invented figures.
- New i18n keys go into all four catalogs in `internal/i18n/i18n.go`; `zh` and `ja` may reuse the English text.
- Ranges are exactly `1h` (default, 1-minute buckets) and `24h` (15-minute buckets).
- Tests run one Docker container at a time: `bash .superpowers/sdd/t.sh <packages>`. No local Go.
- Run the `verify` skill (`pre-commit`) before each code commit. Commit messages end with `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`. Never stage `.claude/`, `.superpowers/`, `bash.exe.stackdump`, `haproxy-migrasi/`. No push.

## Review Focus

1. Log rotated a few minutes ago: the 24h chart starts where data starts, and the page says since when (Task 4).
2. Access log missing or unreadable: Traffic and Logs say so in words, never a page of zeros that reads as "no traffic" (Tasks 4, 5).
3. `Host` with port or capitals, and `?site=` naming an unknown domain (Tasks 3, 4).
4. Search text such as `//evil.example` or `a b&range=9` stays on this server, escaped (Task 6).
5. A role without `view_security` or `view_logs`: no menu item, search box or link leads to a 403 (Tasks 2, 6).

---

### Task 1: Stylesheet and tokens

**Files:**
- Create: `cmd/haproxy-gui/static/app.css`, `cmd/haproxy-gui/styles_test.go`, `internal/web/asset.go`
- Modify: `cmd/haproxy-gui/templates/{layout,login,acl,config,error_pages,incident_detail,security_event}.html`, `cmd/haproxy-gui/routes.go`, `internal/web/funcs.go`, `cmd/haproxy-gui/templates_test.go`, `cmd/haproxy-gui/inline_style_test.go`

**Interfaces:**
- Produces: `web.SetAssetVersion(v string)`; template func `asset "app.css"` returning `/static/app.css?v=<v>`. `routes.go` `init()` sets `v` to the first 10 hex characters of the SHA-256 of `static/app.css`.

- [ ] **Step 1: Write the failing tests** in `styles_test.go`

```go
// TestAppCSS_Contrast parses the :root and [data-theme="light"] blocks of
// static/app.css and requires a WCAG ratio >= 4.5 for, in both themes:
// ink/bg, ink/surface, ink-muted/bg, ink-muted/surface, accent/surface,
// accent-ink/accent, ok/surface, warn/surface, bad/surface.
// TestTemplates_NoRawColour: no match of (^|[^&])#[0-9a-fA-F]{3,8}\b or rgba?\(
// in templates/*.html, outside lines between
// "<!-- preview:start -->" and "<!-- preview:end -->".
// TestLayout_LinksStylesheet: layout.html and login.html contain
// `href="{{asset "app.css"}}"` and no "<style>".
// TestStatic_AppCSSServed: GET /static/app.css -> 200, Content-Type starts "text/css".
```

In `templates_test.go`, point `TestLayout_CommandCenterComponents` at `static/app.css`, and change the `theme_light_selector` row to expect `/static/app.css?v=`.

- [ ] **Step 2: Run** `bash .superpowers/sdd/t.sh ./cmd/haproxy-gui/`. Expected: FAIL, `app.css` does not exist.

- [ ] **Step 3: Move the CSS.** Copy the whole `<style>` body of `layout.html` into `app.css`, then the login-only rules under a `body.login-page` prefix. Delete both `<style>` blocks. Both pages keep the inline theme script (add it to `login.html`, fallback `"dark"`). Register the `.css` MIME type beside `.js`.

- [ ] **Step 4: Apply the tokens.** Card radius `14px`. Light theme: `--bg #f5f7fb`, `--surface #ffffff`, `--accent #0b5fe0`, `--bad #b80f3f`, `--warn #a84a00`, `--ok #0b7068`, `--shadow-card 0 1px 2px rgba(16,24,40,.05)`. Dark theme: `--accent #5b9bff`, `--bad #ff7a93`, `--warn #f5a524`, `--ok #2dd4bf`, `--shadow-card none`. Soft variants follow their colour. Nudge a value only if the contrast test fails.

- [ ] **Step 5: Replace raw colours** in the templates and in `u-...` classes that use white-alpha or navy backgrounds (use `--surface-2`, `--border`, the `badge-*` classes). Wrap the error-page preview frame of `error_pages.html` in the two preview comments. Lower `inlineStyleBaseline` entries that drop.

- [ ] **Step 6: Run** the same command. Expected: `ok haproxy-gui/cmd/haproxy-gui`.

- [ ] **Step 7: Commit** `refactor: move the stylesheet to app.css and use colour tokens everywhere`

### Task 2: Menu data and shell

**Files:**
- Create: `internal/web/nav.go`, `internal/web/nav_test.go`
- Modify: `internal/web/chrome.go`, `internal/web/errorpages.go:59` (active key `error_pages`), `cmd/haproxy-gui/main.go`, `cmd/haproxy-gui/templates/layout.html`, `static/app.css`, `static/app.js`, `internal/i18n/i18n.go`, `cmd/haproxy-gui/templates_test.go`

**Interfaces:**
- Produces:
  - `type NavItem struct { Key, Href, LabelKey string; Icon template.HTML; Cap store.Capability; Scoped bool }` (zero `Cap` = everyone; `Scoped` only for `traffic`, `logs`)
  - `type NavGroup struct { LabelKey string; Items []NavItem }`
  - `func NavFor(role store.Role) []NavGroup` (empty groups dropped)
  - `func NavKey(active string) string`: `waf`, `policy`, `incidents`, `alerts` map to `secops`
  - `func Crumbs(active string) []string` (label keys, parent first)
  - `Chrome` gains `Nav []NavGroup`, `Current string`, `Crumbs []string`, `Version string`
  - `func SetShell(s ShellSource)`; `type ShellSource struct { Version string }` (Tasks 3 and 7 add fields)

- [ ] **Step 1: Write the failing tests**

```go
// TestNavFor_PerRole: for each of the 8 roles the keys equal the spec table
// filtered by role.Can(cap); no group is empty.
// Full list, in order: dashboard security traffic logs | domains pools nodes
// certs acl queue | secops blocked ask | config error_pages fleet integrations
// users audit settings
// TestNavKey: NavKey("waf")=="secops", ("policy")=="secops",
// ("incidents")=="secops", ("alerts")=="secops", ("audit")=="audit".
// TestCrumbs: Crumbs("waf") == {"nav_secops","nav_waf"}; Crumbs("pools") == {"nav_pools"}.
```

In `templates_test.go` replace the four `nav_group_*` rows with `>Pantau</div>`, `>Situs</div>`, `>Keamanan</div>`, `>Sistem</div>`; add rows for `>Aturan otomatis</a>` on `/secops` and `class="crumbs"` on `/waf`. In `routes_test` style, add `TestNav_EveryHrefHasRoute`: every `NavFor(super_admin)` href, requested on `buildRoutes`, is not 404. (`/domains` is added in Task 3; until then skip that key.)

- [ ] **Step 2: Run** `bash .superpowers/sdd/t.sh ./internal/web/ ./cmd/haproxy-gui/`. Expected: FAIL, `NavFor` undefined.

- [ ] **Step 3: Implement `nav.go`** from the spec table, then fill the new `Chrome` fields in `NewChrome`. `main.go` calls `web.SetShell` with `version`. Menu labels: Ringkasan, Serangan, Trafik, Log trafik, Domain, Aturan otomatis (tab in `flow_strip`), and group keys `nav_grp_situs`, `nav_grp_keamanan`, `nav_grp_sistem`.

- [ ] **Step 4: Rebuild the shell** in `layout.html`: sidebar ranges over `.Nav`; user card holds email, role, language form, logout; header holds collapse button, crumbs prefixed "Semua domain", theme toggle, bell; footer "Versi panel {{.Version}}". The account menu moves into the sidebar user card, so the `header_account_menu` test row becomes `class="user-card"`. Collapse state is a class on `<html>` stored in `localStorage` key `gateway_sidebar`; collapsed items keep `title` and `aria-label`. Below 900px the drawer behaves as today.

- [ ] **Step 5: Run** the same command. Expected: both packages `ok`.

- [ ] **Step 6: Commit** `feat: build the new menu, sidebar and header from menu data`

### Task 3: Domain list, scope, picker and `/domains`

**Files:**
- Create: `internal/web/sites.go`, `internal/web/scope.go`, `internal/web/domains.go`, their `_test.go` files, `cmd/haproxy-gui/templates/domains.html`, `internal/haproxylog/host.go`
- Modify: `internal/web/chrome.go`, `cmd/haproxy-gui/{routes,main}.go`, `templates/layout.html`, `static/app.js`

**Interfaces:**
- Consumes: `readMapFile`, `PoolService.load`, `PoolService.mapPaths`, `SetShell`.
- Produces:
  - `haproxylog.NormalizeHost(h string) string` (lower case, port removed)
  - `func NewSiteList(httpMap, httpsMap string, now func() time.Time) *SiteList`; `List() ([]string, error)` (merged, normalised, sorted, cached 30s; error only when neither file can be read)
  - `type Scope struct { Site, Range string; Unknown bool; Window, Step time.Duration }`
  - `func ParseScope(r *http.Request, sites []string) Scope`
  - `func (s Scope) Link(path string) string`
  - `func (c Chrome) WithScope(s Scope) Chrome`; `func (c Chrome) SiteLink(site string) string`
  - `Chrome` gains `Sites []string`, `SitesErr bool`, `Scope Scope`, `Scoped bool`
  - `DomainsHandler{*PoolService}`

- [ ] **Step 1: Write the failing tests**

```go
// TestNormalizeHost: "OMS.cni.net.id:443" -> "oms.cni.net.id".
// TestSiteList: duplicates across maps appear once; comments skipped; both
// files missing -> error; one missing -> list from the other.
// TestParseScope: defaults 1h/1m; range=24h -> 24h/15m; range=7d -> 1h;
// site=OMS.CNI.NET.ID known -> lower case; unknown site -> Site "", Unknown true.
// TestScopeLink: Scope{Site:"a.id",Range:"24h"}.Link("/logs") == "/logs?range=24h&site=a.id";
// default scope -> "/logs".
// TestChromeSiteLink: on a scoped page stays on it; elsewhere -> "/traffic?site=a.id".
// TestDomainsHandler: row has domain, http and https pool names, "2/3" up count;
// a domain pointing at a pool absent from the config shows "Pool tidak ditemukan".
```

- [ ] **Step 2: Run** `bash .superpowers/sdd/t.sh ./internal/web/ ./internal/haproxylog/ ./cmd/haproxy-gui/`. Expected: FAIL, undefined symbols.

- [ ] **Step 3: Implement** the types above; add `Sites func() ([]string, error)` to `ShellSource`.

- [ ] **Step 4: Picker and page.** Sidebar card is a `<details>`: summary "Semua domain / N domain dipantau" or the selected domain; a filter input (JS only hides non-matching links); links from `SiteLink`. Menu items with `Scoped` link through `.Scope.Link .Href`, so Traffic and Logs keep the chosen domain and range. Error text "Daftar domain tidak terbaca". Route `GET /domains` with `requireAuth`; add the menu-route test key skipped in Task 2. "Lihat trafik" links `/traffic?site=`, "Kelola" links `/pools/{name}`.

- [ ] **Step 5: Run** the same command. Expected: `ok`. **Commit** `feat: add the domain picker and the Domain page`

### Task 4: Real traffic figures

**Files:**
- Create: `internal/traffic/window.go`, `internal/traffic/window_test.go`
- Modify: `internal/haproxylog/reader.go`, `internal/web/traffic.go`, `internal/web/dashboard_chart.go`, `templates/traffic.html`, `templates/line_chart.html`, `templates/layout.html` (range control), `inline_style_test.go`

**Interfaces:**
- Consumes: `Scope`, `NormalizeHost`, `WithScope`.
- Produces:
  - `haproxylog.Scan(path string, fn func(Line)) error`
  - `type WindowQuery struct { Now time.Time; Window, Step time.Duration; Host string }`
  - `type WindowStats struct { Summary Summary; Buckets []Bucket; DataFrom time.Time; Approx bool }`
  - `func ScanWindow(path string, q WindowQuery) (WindowStats, error)`
  - `type WindowCache struct{...}`; `Get(path string, q WindowQuery) (WindowStats, error)`: 30s TTL, at most 32 entries, one mutex held across the scan
  - `requestChart` gains `FirstX int`; `chartFromSeries(counts []int, labels []string, unit string, from int)`
  - `lineChartView` gains `Per string` ("per menit" / "per 15 menit")

- [ ] **Step 1: Write the failing tests**

```go
// TestScanWindow_Totals: sum of Buckets[i].Requests == Summary.TotalRequests;
// lines older than the window are excluded; broken lines ignored.
// TestScanWindow_Host: Host "a.id" counts "A.id:443"; lines without host excluded.
// TestScanWindow_DataFrom: oldest line 10 minutes old, window 24h -> DataFrom is that time.
// TestScanWindow_Missing: missing file -> error wrapping os.ErrNotExist.
// TestScanWindow_Cap: 10001 distinct paths -> Approx true, TotalRequests 10001.
// TestWindowCache: second Get within 30s returns the first result after the file grew.
// TestChartFromSeries_From: from=30 of 60 -> first point x == FirstX > 0.
// TestTrafficPage_NoLog: missing log renders "Log belum bisa dibaca", no stat tiles.
```

- [ ] **Step 2: Run** `bash .superpowers/sdd/t.sh ./internal/traffic/ ./internal/haproxylog/ ./internal/web/ ./cmd/haproxy-gui/`. Expected: FAIL.

- [ ] **Step 3: Implement** `Scan` and `ScanWindow` (keep running counters and sums, never a slice of lines; 10,000 distinct keys per top list). `Summary` semantics stay as `AggregateLines`.

- [ ] **Step 4: Rewrite the Traffic page:** delete the fake series and `RenderSVGChart` use; two `line_chart`s (requests, 5xx) starting at `DataFrom`; texts "Data tersedia sejak HH:MM", "Daftar teratas adalah perkiraan", "Domain tidak dikenal, menampilkan semua domain". Range control in the header as two links in a segmented control (`.seg`), shown when `.Scoped`. Remove the page's `style=` attributes and lower its baseline to 0. Delete `RenderSVGChart` if nothing else calls it.

- [ ] **Step 5: Run** the same command. Expected: `ok`. **Commit** `fix: draw the traffic charts from real log data`

### Task 5: Logs follow domain and range

**Files:**
- Modify: `internal/haproxylog/reader.go`, `internal/web/logs.go`, `internal/web/logs_test.go`, `templates/logs.html`

**Interfaces:**
- Consumes: `Scope`, `WindowCache`, `NormalizeHost`.
- Produces: `haproxylog.Filter` gains `Host string`, `Since time.Time`; `LogHandler` gains `Now func() time.Time` (nil = `time.Now`).

- [ ] **Step 1: Write the failing tests:** `?site=a.id` lists only that host; default lists only the last hour; `?date=` ignores `range` and renders the range control with `aria-disabled="true"`; the filter form carries hidden `site` and `range`; missing log keeps the existing error message.
- [ ] **Step 2: Run** `bash .superpowers/sdd/t.sh ./internal/haproxylog/ ./internal/web/`. Expected: FAIL.
- [ ] **Step 3: Implement.** Chart uses the range's step; heading reads "1 jam" or "24 jam". With a date set, the chart covers that date's last hour.
- [ ] **Step 4: Run** again. Expected: `ok`. **Commit** `feat: filter the log page by domain and time range`

### Task 6: Search box

**Files:**
- Create: `internal/web/search.go`, `internal/web/search_test.go`
- Modify: `cmd/haproxy-gui/routes.go`, `templates/layout.html`

**Interfaces:**
- Produces: `SearchHandler{ Sites func() ([]string, error) }`; `GET /search?q=` behind `requireAuth, requireViewLogs`; always 303.

- [ ] **Step 1: Write the failing table test**

```go
// "203.0.113.9"          -> "/security/ip/203.0.113.9"  (role with view_security)
// "203.0.113.9"          -> "/logs?q=203.0.113.9"       (logs role without view_security)
// "::ffff:203.0.113.9"   -> "/security/ip/203.0.113.9"
// "A.id" (known)         -> "/traffic?site=a.id"
// "//evil.example"       -> "/logs?q=%2F%2Fevil.example"
// "a b&range=9"          -> "/logs?q=a+b%26range%3D9"
// ""                     -> "/logs"
```

Plus a template row: the search form is absent for a role without `view_logs`.

- [ ] **Step 2: Run** `bash .superpowers/sdd/t.sh ./internal/web/ ./cmd/haproxy-gui/`. Expected: FAIL.
- [ ] **Step 3: Implement** with `netip.ParseAddr` and `url.Values`; header form `method="get" action="/search"`.
- [ ] **Step 4: Run** again. Expected: `ok`. **Commit** `feat: add header search for addresses, domains and log text`

### Task 7: Server health card

**Files:**
- Create: `internal/sysinfo/history.go`, `internal/sysinfo/history_test.go`
- Modify: `internal/web/chrome.go`, `cmd/haproxy-gui/main.go`, `templates/layout.html`

**Interfaces:**
- Produces: `func NewHistory(s *Sampler, size int) *History`; `Sample() error`; `Run(ctx context.Context, every time.Duration)`; `Points() []HealthPoint` (`HealthPoint{ CPU, Mem float64 }`, percent, oldest first). `ShellSource` gains `Health func() []sysinfo.HealthPoint`, `Host string`.

- [ ] **Step 1: Write the failing tests** (fixtures as in `sysinfo_test.go`): first `Sample` records nothing (no CPU baseline); 61 more keep 60; unreadable `/proc` returns an error and records nothing.
- [ ] **Step 2: Run** `bash .superpowers/sdd/t.sh ./internal/sysinfo/`. Expected: FAIL.
- [ ] **Step 3: Implement.** `main.go` starts `Run` every 15s with its own `NewSampler()`. Card: hostname, dot from `.Header.Connected`, CPU and memory figure plus a polyline; fewer than two points shows "Mengumpulkan data"; if `Sample` has only ever failed, hide CPU and memory.
- [ ] **Step 4: Run** `bash .superpowers/sdd/t.sh ./internal/sysinfo/ ./internal/web/ ./cmd/haproxy-gui/`. Expected: `ok`. **Commit** `feat: show server health in the sidebar`

### Task 8: Font

**Files:**
- Create: `cmd/haproxy-gui/static/plus-jakarta-sans.woff2`, `static/plus-jakarta-sans-OFL.txt`
- Modify: `static/app.css`, `cmd/haproxy-gui/routes.go`, `styles_test.go`

- [ ] **Step 1: Ask before downloading.** State source (`@fontsource-variable/plus-jakarta-sans` on jsDelivr, files `files/plus-jakarta-sans-latin-wght-normal.woff2` and `LICENSE`), exact version and size. Wait for yes.
- [ ] **Step 2: Failing test:** `GET /static/plus-jakarta-sans.woff2` -> 200, `font/woff2`; `app.css` has `font-display: swap`.
- [ ] **Step 3: Implement** `@font-face` (weight 200 800), put the family first in `body`, keep the system stack for `:lang(zh)` and `:lang(ja)`, register the MIME type.
- [ ] **Step 4: Run** `bash .superpowers/sdd/t.sh ./cmd/haproxy-gui/`. Expected: `ok`. **Commit** `feat: use Plus Jakarta Sans`

### Task 9: Whole-app check

- [ ] **Step 1:** `bash .superpowers/sdd/t.sh ./...`. Expected: every package `ok`.
- [ ] **Step 2:** Time `ScanWindow` over a generated 200,000-line log with a throwaway benchmark (not committed). Target: under 3s. Report the figure.
- [ ] **Step 3:** Render every page with `PREVIEW_DIR` set (see `templates_test.go`), view them in the browser at 1280px and 375px in both themes, compare with the four reference images. No sideways scroll, no unreadable text. Fix in one batch.
- [ ] **Step 4:** `bash release.sh`, then give the user the `scp -P 2212` and `apply-release.sh` commands for server 2. Server 1 only after the user has checked server 2.
