# Trafik: Globe and Live List Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Put a spinning globe at the top of `/traffic` with a live list of arriving requests under it.

**Architecture:** A byte-offset reader in `haproxylog` returns only what was appended since the last call. A JSON route turns those lines into rows and country counts. Two small scripts draw the globe (`static/map.js`, extended) and the list (`static/live.js`, new).

**Tech Stack:** Go `html/template` and `net/http`, plain JavaScript, canvas. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-29-gui-trafik-globe-langsung-design.md`

## Global Constraints

- CSP stays: nothing loaded from outside the server, no `style` attribute in templates.
- Log text reaches the page only through `textContent`, never as HTML.
- `haproxy.cfg` and map files are not written.
- Rows, addresses and paths are sent only to users with `view_security`.
- Paths are shown without query string.
- UI text is Indonesian, as on the rest of the page.
- Live route reads at most 1 MB per call; first call reads the last 64 KB.
- Colours come from CSS tokens in `static/app.css`.
- Tests run with `timeout 590 bash .superpowers/sdd/t.sh ./...` (no local Go).

## Review Focus

- Log rotated between two polls: reading restarts at the new file, nothing is counted twice, no error shown.
- A half-written last line: left for the next call, not counted, not shown broken.
- A forged `CF-Connecting-IP` from a direct client: the connection address is shown.
- A path or host containing `<script>`: shown as text.
- A tab left open overnight, or a session that expires: polling stops while hidden and stops for good on a login redirect.

---

### Task 1: Read what was appended to the log

**Files:**
- Create: `internal/haproxylog/follow.go`
- Test: `internal/haproxylog/follow_test.go`

**Interfaces:**
- Produces: `func Follow(path string, after int64) (lines []Line, next int64, skipped bool, err error)`. `after < 0` means first call.
- Constants: `followFirst = 64 << 10`, `followMax = 1 << 20`.

- [ ] **Step 1: Write the failing tests**
  - `TestFollowFirstCall`: file with 3 request lines, `after=-1` → 3 lines, `next` == file size, `skipped` false.
  - `TestFollowAppended`: append 2 lines, call with previous `next` → exactly those 2.
  - `TestFollowPartialLine`: append a line without `\n` → 0 lines, `next` unchanged; add `\n` → 1 line.
  - `TestFollowRotated`: replace the file with a shorter one holding 1 line → that 1 line, `skipped` false.
  - `TestFollowSkips`: append more than 1 MB → `skipped` true, first returned line is whole, `next` == size.
  - `TestFollowDropsNonRequests`: a startup notice line is not returned.
- [ ] **Step 2: Run tests**, expect FAIL `undefined: Follow`.
- [ ] **Step 3: Implement `Follow`.** Seek to the start point; when the start is not a line boundary (first call or skip), drop up to the first `\n`. Return only lines up to the last `\n`; keep lines with `ClientIP != ""`.
- [ ] **Step 4: Run tests**, expect PASS.
- [ ] **Step 5: Commit** `feat: read lines appended to the access log`.

### Task 2: Live traffic route

**Files:**
- Create: `internal/web/traffic_live.go`
- Test: `internal/web/traffic_live_test.go`
- Modify: `cmd/haproxy-gui/routes.go` (next to `GET /traffic`)

**Interfaces:**
- Consumes: `haproxylog.Follow`, `timemachine.FromLine(l) (Request, bool)`, `GeoLocator` as used by `SecurityHandler`.
- Produces: `type TrafficLive struct { LogPath string; Geo interface{ Lookup(string) geoip.Info } }`, route `GET /api/traffic/live?after=&site=` (requireAuth).
- JSON: `{"posisi":int,"baru":int,"terlewat":bool,"negara":{"ID":3},"baris":[{"waktu":"15:04:05","ip":"","negara":"","domain":"","path":"","method":"","status":200,"tanda":""}]}`. `baris` newest first, at most 50, omitted without `view_security`. `tanda` is `"ditolak"`, `"dicatat"` or `""`.
- IP: `Request.IP` when `FromLine` reports true, else the connection address.
- `tanda`: `ditolak` when `Line.Layer` is a refusing layer, or status 403/429 with `Server == "<NOSRV>"`; `dicatat` when the layer only logs (`Layer` ends in `log`).
- `baru` is 0 on the first call.

- [ ] **Step 1: Write the failing tests** (role set as in `timemachine_test.go` `tmRequest`)
  - `TestLiveFirstCall`: 3 lines → `baru == 0`, `len(baris) == 3`, newest first, `posisi` > 0.
  - `TestLiveSince`: append 2 → `baru == 2`.
  - `TestLiveSiteFilter`: `site=a.id` counts and lists only that host.
  - `TestLiveWithoutViewSecurity`: viewer role without `view_security` → no `baris` key in the body.
  - `TestLiveNoQueryString`: request `/p?token=abc` → body has no `token=abc`.
  - `TestLiveForwardedAddress`: Cloudflare connection with marked visitor → visitor IP; direct connection with a forged visitor → connection IP.
  - `TestLiveMarks`: layer lines give `ditolak` and `dicatat`; a `<NOSRV>` 429 gives `ditolak`.
  - `TestLiveNoLog`: missing file → status 503.
  - `TestLiveNotStored`: response has `Cache-Control: no-store`.
- [ ] **Step 2: Run tests**, expect FAIL `undefined: TrafficLive`.
- [ ] **Step 3: Implement and register the route.** A bad `after` counts as first call. Country codes come from `Geo.Lookup(ip).Country`; nil `Geo` leaves them empty.
- [ ] **Step 4: Run tests**, expect PASS.
- [ ] **Step 5: Commit** `feat: serve live traffic as JSON`.

### Task 3: Put the globe panel first

**Files:**
- Modify: `internal/web/trafficmap.go`, `internal/web/trafficmap_test.go`
- Modify: `cmd/haproxy-gui/templates/traffic.html`, `templates/traffic_map.html`, `static/app.css`
- Test: `cmd/haproxy-gui/traffic_map_page_test.go`

**Interfaces:**
- Produces in `mapView`: `Total int` (rollup total), `Tiles []summaryRow` (always the six continents in the order Amerika Utara, Amerika Selatan, Eropa, Afrika, Asia, Oseania), `Top string` (largest tile, empty when all zero), `CanLive bool`, `Site string`. Removes `LiveURL`, `Events`, `addLive`.
- Markup hooks used by Tasks 4 and 5: `#origin-map`, buttons `data-map-view`, `data-globe="spin|out|in|reset"`, `#live-total`, `#live-since`, `#live-list[data-site]`, buttons `data-live-filter="all|attack"` and `data-live-pause`, `#live-state`.

- [ ] **Step 1: Write the failing tests**
  - `TestMapTiles`: six tiles in order, zeros included, `Top == "Asia"`, `Total` equals the rollup total.
  - Page test: `id="origin-title"` appears before `Total permintaan`; the four `data-globe` buttons exist; `#live-list` is present with `view_security` and absent without; the 7 day range still renders the panel.
  - Replace `TestMapLive` with a test that `CanLive` follows `view_security`.
- [ ] **Step 2: Run tests**, expect FAIL.
- [ ] **Step 3: Implement.** In `traffic.html` render `traffic_map` right after the lead paragraph. The country table moves below the live list. Load `/static/live.js` with `defer` for every role, because the since-opened counter is shown to everyone; `CanLive` controls only the list markup.
- [ ] **Step 4: Run tests**, expect PASS.
- [ ] **Step 5: Commit** `feat: put the globe first on the traffic page`.

### Task 4: Globe that spins, zooms and marks arrivals

**Files:**
- Modify: `cmd/haproxy-gui/static/map.js`, `static/app.css`
- Test: `cmd/haproxy-gui/traffic_map_page_test.go`

**Interfaces:**
- Produces: `window.guiGlobe = { ping(codes /* {"ID":3} */) }`.

- [ ] **Step 1: Write the failing test** `TestGlobeScript`: the embedded `map.js` contains `prefers-reduced-motion`, `guiGlobe`, `visibilitychange` and the default view `"globe"`.
- [ ] **Step 2: Run test**, expect FAIL.
- [ ] **Step 3: Implement.** Default view `globe`; saved `guiMapView` wins. Spin 4 degrees per second with `requestAnimationFrame`, stopped while dragging, while `document.hidden`, while the flat map shows, and from the start under reduced motion; remember the choice in `localStorage.guiGlobeSpin`. Zoom 1 to 3 in steps of 0.5 by scaling the radius; reset returns to `lon=115, lat=0, zoom=1`. Graticule every 20 degrees; rim glow with a radial gradient; arrival dots at the mean point of each country's largest ring, fading over 10 s. Resolve fill colours once per theme change, not per frame.
- [ ] **Step 4: Run test**, expect PASS.
- [ ] **Step 5: Commit** `feat: spin and zoom the traffic globe`.

### Task 5: Live list

**Files:**
- Create: `cmd/haproxy-gui/static/live.js`
- Modify: `static/app.css`
- Test: `cmd/haproxy-gui/traffic_map_page_test.go`

**Interfaces:**
- Consumes: Task 2 JSON, Task 3 hooks, `window.guiGlobe.ping`.

- [ ] **Step 1: Write the failing test** `TestLiveScript`: the embedded `live.js` contains `textContent`, `document.hidden`, and no `innerHTML`.
- [ ] **Step 2: Run test**, expect FAIL.
- [ ] **Step 3: Implement.** Poll every 5 s with one request in flight at most. Keep 50 rows. `Serangan` shows rows with `tanda != ""`. Pause stops list and dots, keeps polling the count. `terlewat` adds `+` to the since-opened number. A failed call shows "Terputus, mencoba lagi"; a 401/403 or non-JSON answer stops polling and shows "Sesi berakhir. Muat ulang halaman." A 503 shows "Daftar langsung tidak tersedia". IP links go to `/security/ip/` with `encodeURIComponent`.
- [ ] **Step 4: Run test**, expect PASS.
- [ ] **Step 5: Commit** `feat: list arriving requests live`.

### Task 6: Check in a browser

**Files:** none kept; temporary test harness under `.superpowers/`.

- [ ] **Step 1:** Render `/traffic` with sample rollup data and a growing sample log; open it at 1280 px and 375 px, light and dark.
- [ ] **Step 2:** Expected: no sideways scroll; globe spins and stops; zoom and reset work by keyboard; new lines appear within 5 s; no console error.
- [ ] **Step 3:** Time one live call with 1,000 new lines and record it in the final message.
- [ ] **Step 4:** Delete the temporary harness. Commit only if a fix was needed.
