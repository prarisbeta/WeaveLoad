# Command Center UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle the whole Konsol Gateway interface to the approved Command Center mockup, dark by default with the light theme kept.

**Architecture:** Colour and shape live in CSS custom properties in `cmd/haproxy-gui/templates/layout.html`. A new header cluster (Connected badge, bell, Admin menu) is fed by a small status probe read inside `NewChrome`. Pages adopt shared CSS classes; charts are server-rendered SVG that reuse `internal/web/dashboard_chart.go`.

**Tech Stack:** Go `html/template`, htmx, plain CSS, inline SVG. Tests run through `bash scripts/gotest.sh [pkgs]` (Docker). No Go on the host.

**Spec:** `docs/superpowers/specs/2026-12-12-command-center-ui-design.md`

## Global Constraints

- No front-end build step, no JavaScript framework, no web fonts. System font stack only.
- House rule: no new `style=` attributes. The CSP in `cmd/haproxy-gui/routes.go:416` does allow `'unsafe-inline'` for styles, so this is a project rule enforced by a test (Task 6), not a CSP limit.
- Colour only through CSS variables; no raw hex in component rules.
- Text contrast at least 4.5:1 in both themes. Touch targets at least 44 px at 375 px width. Visible focus rings. Honour `prefers-reduced-motion`.
- New visible strings get Indonesian and English keys in `internal/i18n/i18n.go`; Chinese and Japanese fall back.
- Existing rows in `cmd/haproxy-gui/templates_test.go` must keep passing.
- A figure is shown only if a handler computes it. No placeholder numbers.
- Files in this repo are mixed LF/CRLF. After scripted edits run `sed -i 's/\r$//'` on the Go files you touched, then gofmt through Docker.
- Each wave is built with `VER=<tag> bash release.sh` and uploaded by the user, one release per wave (Wave 3 has three).

## Review Focus

1. First load with no saved theme (and with JavaScript blocked) must show dark, not a flash of light. Pinned in Task 1.
2. A user whose saved theme is `light` must stay light. Pinned in Task 1.
3. A role without `view_security` must see no bell and the page must not query attention data. Pinned in Task 2.
4. With no runtime source configured the Connected badge must be hidden, not green. Pinned in Task 2.
5. A very long email in the Admin menu must not overflow at 375 px. Pinned in the Task 3 visual step.
6. Charts with zero data must show an empty-state line, not a flat or broken SVG. Pinned in Task 7.

---

## Wave 1: tokens, sidebar, header

### Task 1: Dark default tokens

**Files:**
- Modify: `cmd/haproxy-gui/templates/layout.html` (theme bootstrap near line 58, token blocks lines 68-123)
- Test: `cmd/haproxy-gui/templates_test.go`

**Interfaces:**
- Produces: dark values in `:root`; light values under `[data-theme="light"]`; the same variable names as today (`--bg --surface --surface-2 --border --ink --ink-muted --accent --accent-ink --accent-soft --ok --ok-soft --warn --warn-soft --bad --bad-soft --radius-card --radius-control --shadow-card --sidebar-w`) plus `--info` and `--info-soft`.

- [ ] **Step 1: Write the failing tests** as new rows in the `pages` table: `{"theme_default_dark", http.MethodGet, "/secops", nil, `getItem("gateway_theme") || "dark"`}` and `{"theme_light_selector", http.MethodGet, "/secops", nil, `[data-theme="light"] {`}`.
- [ ] **Step 2: Run** `bash scripts/gotest.sh ./cmd/haproxy-gui`. Expected: FAIL on both rows.
- [ ] **Step 3: Restructure the tokens.** Move the dark values into `:root`, put the current light values under `[data-theme="light"]`, delete the `@media (prefers-color-scheme: dark)` block, and make the bootstrap script `var t = localStorage.getItem("gateway_theme") || "dark"; document.documentElement.setAttribute("data-theme", t);`. Retune dark values toward the mockup: `--bg #0a1020`, `--surface #101a2e`, `--surface-2 #16223a`, `--border #22314d`, accent `#3b82f6` with `--accent-ink #ffffff`. Add `--info #60a5fa` and `--info-soft rgba(96,165,250,.15)`.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `feat: dark theme is the default, light kept under data-theme`.

### Task 2: Header status probe

**Files:**
- Create: `internal/web/chrome_status.go`, `internal/web/chrome_status_test.go`
- Modify: `internal/web/chrome.go` (struct `Chrome`, `NewChrome`), `cmd/haproxy-gui/main.go`

**Interfaces:**
- Produces:
  - `type ChromeStatus struct { Known, Connected bool; Attention int; ShowBell bool }`
  - `type ChromeProbe func(r *http.Request) ChromeStatus`
  - `func SetChromeProbe(p ChromeProbe)` (package level, safe to call once at startup)
  - `Chrome.Status ChromeStatus`, filled by `NewChrome` through the probe; zero value when no probe is set.
  - `func NewChromeProbe(stats StatsSource, attn SecopsStore, ttl time.Duration, now func() time.Time) ChromeProbe`
- Consumes: `StatsSource` (`dashboard.go`), `collectAttention(SecopsStore)` and `attention.Total()` (`secops.go`), `auth.UserFromContext`, `store.CapViewSecurity`.

- [ ] **Step 1: Write failing tests** in `chrome_status_test.go`: `TestChromeProbe_ConnectedFollowsStats` (stats error gives `Known=true, Connected=false`; success gives `Connected=true`), `TestChromeProbe_NilStatsIsUnknown` (`Known=false`), `TestChromeProbe_BellOnlyWithViewSecurity` (viewer role: `ShowBell=false` and the attention fake records zero calls), `TestChromeProbe_CountsAttention` (2 pending + 1 alert gives `Attention=3`), `TestChromeProbe_CachesForTTL` (two calls inside the ttl hit the stats fake once; a call after the ttl hits it again).
- [ ] **Step 2: Run** `bash scripts/gotest.sh ./internal/web`. Expected: FAIL, symbols undefined.
- [ ] **Step 3: Implement** the probe. The connection result and the attention count are cached per ttl (one mutex, one struct); the per-user part (`ShowBell`) is decided from the request's user on every call. Wire it in `main.go` with ttl 5 seconds: `web.SetChromeProbe(web.NewChromeProbe(runtimeClient, store, 5*time.Second, time.Now))`.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `feat: header status probe for the connection badge and attention bell`.

### Task 3: Header markup and Admin menu

**Files:**
- Modify: `cmd/haproxy-gui/templates/layout.html` (new header cluster above `main`, move user card and logout out of the sidebar footer), `internal/i18n/i18n.go` (`hdr_connected`, `hdr_disconnected`, `hdr_bell`, `hdr_account`)
- Test: `cmd/haproxy-gui/templates_test.go`

**Interfaces:**
- Consumes: `Chrome.Status` (Task 2).
- Produces: classes `.app-header`, `.status-badge`, `.status-badge.ok`, `.status-badge.bad`, `.bell`, `.bell-count`, `.account-menu` (a `<details>`).

- [ ] **Step 1: Failing rows**: `header_account_menu` wants `class="account-menu"` on `/secops`; `header_has_logout` wants `action="/auth/logout"`. The probe is unset in this harness, so also add `header_no_badge_without_probe` which asserts the page does not contain `status-badge` (the string is absent when `Known` is false). The Connected, bell-count and bell-hidden cases are covered by Task 2 tests plus one handler-level row that calls `web.SetChromeProbe` with a fake returning `Known: true, Connected: true, ShowBell: true, Attention: 4` and wants `class="bell-count">4<`. Reset the probe with `t.Cleanup(func(){ web.SetChromeProbe(nil) })`.
- [ ] **Step 2: Run** `bash scripts/gotest.sh ./cmd/haproxy-gui`. Expected: FAIL.
- [ ] **Step 3: Implement the markup.** Header holds, right-aligned, the badge (only when `.Status.Known`), the bell link to `/secops` (only when `.Status.ShowBell`, count shown when above zero) and the account `<details>` containing email, role label and the logout form. Pages keep their own `<h1>` and hint; the header carries only the right-hand cluster. Language select and theme toggle stay in the sidebar footer. The email is truncated with `text-overflow: ellipsis` inside a `min-width: 0` container.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Visual check** (see Task 10 method) at 1280 and 375 in both themes; confirm a 60-character email does not widen the page.
- [ ] **Step 6: Commit** `feat: header with connection badge, attention bell and account menu`.

### Task 4: Sidebar styling and Wave 1 release

**Files:**
- Modify: `cmd/haproxy-gui/templates/layout.html` (`.nav-section`, `.nav-link`, `.nav-link.active`, `.brand` rules)

- [ ] **Step 1:** Restyle only: small uppercase spaced group titles, 18 px line icons already present, active item gets `--accent-soft` background with an `--accent` left edge, 44 px minimum link height below 900 px. No markup change.
- [ ] **Step 2: Run** `bash scripts/gotest.sh`. Expected: no FAIL.
- [ ] **Step 3: Visual check** per Task 10, both themes.
- [ ] **Step 4: Commit** `feat: sidebar styling for the command center look`, then `VER=ui1-$(date +%Y%m%d) bash release.sh` and hand the upload commands to the user.

---

## Wave 2: shared components

### Task 5: Component classes

**Files:**
- Modify: `cmd/haproxy-gui/templates/layout.html` (CSS block)
- Test: `cmd/haproxy-gui/templates_test.go`

**Interfaces:**
- Produces: `.stat-tile` with child `.stat-icon`, `.stat-value`, `.stat-label`; `.pill-tabs` and `.pill-tab(.current)`; `.status-pill` with modifiers `.ok .warn .bad .info`; `.switch` (checkbox styled as a toggle); table header style (small uppercase, `--ink-muted`). Existing `panel`, `badge`, `stat-tile`, `sub-tab`, `table-scroll` keep working.

- [ ] **Step 1: Failing rows** asserting the stylesheet defines each selector on `/secops`: `.stat-icon`, `.pill-tab`, `.status-pill.ok`, `.switch`.
- [ ] **Step 2: Run** `bash scripts/gotest.sh ./cmd/haproxy-gui`. Expected: FAIL.
- [ ] **Step 3: Write the CSS** using only variables. `.sub-tab` becomes visually identical to `.pill-tab` so current pages change look without markup edits.
- [ ] **Step 4: Run.** Expected: PASS. Visual check on `/secops` and `/policy`, both themes.
- [ ] **Step 5: Commit** `feat: shared command center components`.

### Task 6: Remove inline styles from the layout and add a ratchet

**Files:**
- Modify: `cmd/haproxy-gui/templates/layout.html` (5 `style=` attributes: theme button, language form, language select, sidebar paddings)
- Create: `cmd/haproxy-gui/inline_style_test.go`

**Interfaces:**
- Produces: `TestTemplates_NoNewInlineStyle` holding a map of file to current `style=` count. Baseline values (from the repo today): acl 31, ask 3, audit 3, blocked 4, config 25, dashboard 9, error_pages 43, incident_detail 52, incident_new 15, incidents 27, integrations 48, layout 0 after this task, login 1, logs 8, nodes 4, policy 8, pools 99, queue 25, report_weekly 7, secops 2, security 7, security_event 25, security_ip 9, security_table 4, settings 2, traffic 13, user_search_results 3, users 12, waf 13. The test fails when any file has more than its baseline, and also fails when a file has fewer so the map is lowered as pages are converted.

- [ ] **Step 1: Write the test** reading `templates/*.html` with `os.ReadDir` and counting `style="`.
- [ ] **Step 2: Run** it. Expected: FAIL only for `layout.html` (5 versus baseline 0).
- [ ] **Step 3: Move the five attributes into classes** (`.theme-btn`, `.lang-form`, `.lang-select`) and run again. Expected: PASS.
- [ ] **Step 4: Commit** `refactor: layout has no inline styles, ratchet test for the rest`. Then run the full suite, build `VER=ui2-$(date +%Y%m%d)`, hand over the upload commands.

---

## Wave 3: pages

For every task in this wave, convert the page's inline styles to classes and lower its baseline in the Task 6 map.

### Task 7: Security release (Pusat Keamanan, Insiden, WAF, Aturan & Riwayat)

**Files:**
- Modify: `internal/web/dashboard_chart.go` (extract `func chartFromCounts(counts []int) requestChart`; `buildRequestChart` calls it), `internal/web/secops.go`, `cmd/haproxy-gui/templates/{secops,incidents,waf,policy}.html`
- Create: `internal/web/security_trend.go`, `internal/web/security_trend_test.go`

**Interfaces:**
- Produces: `func eventTrend(events []store.SecurityEvent, now time.Time, hours int) []int` (events counted per hour bucket by `LastSeen`, oldest first, length `hours`); `SecopsHandler` adds `Trend requestChart` and `Tiles` (active alerts, open incidents, blocked IPs from `BlockedAll`).

- [ ] **Step 1: Failing tests** in `security_trend_test.go`: `TestEventTrend_BucketsPerHour` (three events in the current hour and one two hours ago give `[... 1, 0, 3]`), `TestChartFromCounts_Empty` (all zeros gives `Points == ""`). Add a template row on `/secops` wanting `id="security-trend"`, plus one wanting `Belum ada kejadian` when the store has no events (empty-state line).
- [ ] **Step 2: Run** `bash scripts/gotest.sh ./internal/web ./cmd/haproxy-gui`. Expected: FAIL.
- [ ] **Step 3: Implement** the helpers, the tiles row and the trend panel on Pusat Keamanan; restyle the other three pages with Task 5 classes (policy mode selects keep `<select>`, kill-switch banner uses `.status-pill.bad`).
- [ ] **Step 4: Run tests.** Expected: PASS. Visual check at 1280 and 375, both themes.
- [ ] **Step 5: Commit** `feat: security pages in the command center style`, build `VER=ui3a-...`, hand over upload commands.

### Task 8: Traffic release (Log Trafik, Batas Laju, dashboard)

**Files:**
- Modify: `internal/web/logs.go` (handler), `cmd/haproxy-gui/templates/{logs,queue,dashboard}.html`

**Interfaces:**
- Consumes: `chartCache` and `requestChart` from `dashboard_chart.go`.
- Produces: Log Trafik tiles for total requests, P95 latency and HTTP error rate, each filled only when the log is readable; the "Traffic per Jam" chart; dashboard tiles get `.stat-icon`.

- [ ] **Step 1: Failing rows**: `/logs` wants `id="request-chart"` when the log has lines; with an empty log it wants `Belum ada data trafik`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement**, reusing `chartCache` for the chart and `traffic` helpers for the tiles. Tiles whose value cannot be computed are omitted.
- [ ] **Step 4: Run, visual check, commit** `feat: traffic pages in the command center style`, build `VER=ui3b-...`, hand over upload commands.

### Task 9: Remaining pages release (Tanya AI, MCP & Integrasi, Fleet/Pool/Node)

**Files:**
- Modify: `cmd/haproxy-gui/templates/{ask,ask_result,integrations,settings,fleet,pools,pool_detail,nodes}.html`

- [ ] **Step 1: Failing rows**: none beyond the existing page rows; the pinned behaviour is the ratchet map (pools 99 and others must drop) so lower each page's baseline first and watch `TestTemplates_NoNewInlineStyle` fail.
- [ ] **Step 2: Convert** inline styles to the shared classes page by page until the ratchet passes; Fleet tiles show only counts the hub computes (node count, nodes reporting up).
- [ ] **Step 3: Run** `bash scripts/gotest.sh`. Expected: no FAIL. Visual check every page of this release at 1280 and 375, both themes.
- [ ] **Step 4: Commit** `feat: remaining pages in the command center style`, build `VER=ui3c-...`, hand over upload commands.

### Task 10: Visual check method and docs

**Files:**
- Modify: `docs/DEPLOY.md` (short "UI release check" section)

- [ ] **Step 1: Document the method used in this repo.** Render pages with `PREVIEW_DIR=/src/dist/preview` through the template test (Docker `go test ./cmd/haproxy-gui -run TestPoolPagesRender`), serve `dist/preview` with the `wave1-preview` entry pattern in `.claude/launch.json`, open each page at 1280 and 375 via `resize_window`, and read `document.documentElement.scrollWidth` against `clientWidth` in an iframe per page.
- [ ] **Step 2: Add the contrast check**: for the body text, muted text, accent button and each status pill, compute the ratio from `getComputedStyle` colours in both themes and record any pair below 4.5.
- [ ] **Step 3: Commit** `docs: UI release check procedure`.
