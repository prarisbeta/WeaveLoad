# Traffic Time Machine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run a rate limit, an IP block or detector thresholds against old access logs and show who would have been refused, without touching HAProxy.

**Architecture:** `internal/haproxylog` finds and streams the log with its rotations. A new `internal/timemachine` package holds pure simulators, the report and a one-at-a-time job runner. `internal/web` adds one server-rendered page that polls with a meta refresh.

**Tech Stack:** Go standard library (`compress/gzip`, `net/netip`, `context`), `html/template`. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-23-block-proof-traffic-time-machine-design.md`, section 3 and the "Unit B" tests in section 4.

## Ruling against the spec

Release B1 (the `client-ip` capture block, spec 3.3, `internal/haproxycfg/clientip.go`, `Line.RealIP`) is **not built**. Layer marks (`haproxycfg.EnsureLayerMarks`) already write the forwarded Cloudflare address into every marked line, and the parser already exposes it as `haproxylog.Line.Visitor` with `Line.Marked`. A line is **not assessable** when `ClientIP` is inside `haproxycfg.CloudflareCIDRs` and (`!Marked` or `Visitor == ClientIP`). Cost if wrong: history from a frontend with layer logging off is not assessable; the page says so and links to the layer logging switch.

## Global Constraints

- The simulation has no path to HAProxy: no config write, no runtime socket call.
- Rate window is 10 s per IP; table entries expire 30 s after the last counted request.
- One job at a time (second request: HTTP 409), 10 minute timeout, at most 2,000,000 requests in memory, last 5 results kept in process memory.
- Detector simulation: one day and 200,000 lines (`maxReplayLines`).
- Routes: `GET /security/simulate`, `POST /api/simulate`, `GET /api/simulate/{id}`, `POST /api/simulate/{id}/cancel`. All need `view_security`; POSTs need CSRF.
- UI copy is Indonesian and uses the existing terms (IP Diblokir, daftar izin, Batas laju). No inline `style` attribute (CSP). No external JS.
- Tests run with `timeout 590 bash .superpowers/sdd/t.sh <packages>`.

## Review Focus

1. A request logged late (long download) must be simulated at its accept time, not file order. Pinned in Task 2.
2. A truncated or corrupt `.gz` rotation: skip that file, name it on the page, keep the rest. Pinned in Task 1.
3. A forwarded address from a non-Cloudflare client must be ignored. Pinned in Task 2.
4. An empty result (no log line for the chosen pool) says "tidak ada data", not "0 ditolak, aman". Pinned in Task 4.
5. A CIDR such as `0.0.0.0/0` in the block form: allowed to simulate, but the Terapkan link is hidden for prefixes shorter than /16 (IPv4) or /32 (IPv6). Pinned in Task 5.

---

### Task 1: Log archive reader

**Files:** Create `internal/haproxylog/archive.go`, `internal/haproxylog/archive_test.go`.

**Produces:**
```go
type ArchiveFile struct{ Path string; From, To time.Time; Skipped string } // Skipped != "" explains why
func Archive(active string) ([]ArchiveFile, error)                        // oldest first
func ScanArchive(ctx context.Context, files []ArchiveFile, since, until time.Time, fn func(Line) error) (skipped []ArchiveFile, err error)
func AcceptTimeMillis(raw string) time.Time                               // accept date with .mmm
```

- [ ] **Step 1: Tests.** `TestArchiveOrder`: with `haproxy.log`, `haproxy.log.1`, `haproxy.log.2.gz`, `haproxy.log-20261201.gz` and an unrelated `other.log`, `Archive` returns the four rotations ordered by first accept time. `TestScanArchiveSkipsCorruptGzip`: one `.gz` holding garbage is returned in `skipped`, lines of the other files still reach `fn`. `TestScanArchiveRange`: lines outside `[since, until)` do not reach `fn`. `TestAcceptTimeMillis`: `[26/Sep/2026:08:21:10.602]` gives 602 ms. `TestScanArchiveCancel`: a cancelled context returns `context.Canceled`.
- [ ] **Step 2: Run** `t.sh ./internal/haproxylog/`. Expected: FAIL, undefined `Archive`.
- [ ] **Step 3: Implement.** Match `base`, `base.N[.gz]`, `base-YYYYMMDD[.gz]`. An error returned by `fn` stops the scan. Leave `parseLine` and `Line` unchanged.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: read the access log with its rotations`.

### Task 2: Rate limit and block simulators

**Files:** Create `internal/timemachine/request.go`, `ratelimit.go`, `blocklist.go`, and `_test.go` for each.

**Produces:**
```go
type Request struct{ At time.Time; IP netip.Addr; Status int; Static bool }
func FromLine(l haproxylog.Line) (r Request, assessable bool)
type Verdicts struct{ Refused []bool; Peak map[netip.Addr]int } // index matches reqs after sorting
func SortByTime(reqs []Request)
func RateLimit(reqs []Request, rps int, excludeStatic bool, allow []netip.Prefix) Verdicts
func Block(reqs []Request, block, allow []netip.Prefix) Verdicts
```
`FromLine` uses `Visitor` under the ruling above and `ClientIP` otherwise (a `Visitor` on a non-Cloudflare `ClientIP` is ignored). `Static` is a case-insensitive suffix match of `Path` against `haproxycfg.StaticExtensions`.

The counter copies HAProxy's frequency counter. Per IP keep `start, curr, prev, last`:
```
if at - last > 30s: reset (start = at, curr = prev = 0)
el = at - start
if el >= 10s: prev = curr if el < 20s else 0; curr = 0; start += 10s*(el/10s); el = at - start
rate = curr + prev*(10s - el)/10s
refused = rate > rps
if !refused: curr++; last = at     // a refused request is never counted
```

- [ ] **Step 1: Tests.** `TestRateBoundary`: rps 3, five requests in one second refuse only the fifth (the check reads the rate before counting, `gt 3`). `TestRefusedNotCounted`: after 100 refused requests, a request 20 s later passes. `TestExpiry`: 31 s of silence resets. `TestUnsortedInput`: shuffled input gives the same count. `TestStaticExcluded`, `TestAllowlistNeverRefused`, `TestBlockCIDR` (`203.0.113.0/24` refuses `.7`, not `198.51.100.1`), `TestFromLineCloudflare`: marked CF line uses `Visitor`; unmarked CF line is not assessable; direct client with a forged `Visitor` uses `ClientIP`.
- [ ] **Step 2: Run** `t.sh ./internal/timemachine/`. Expected: FAIL, undefined.
- [ ] **Step 3: Implement** the functions above.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: simulate rate limits and IP blocks on old traffic`.

### Task 3: Report and accuracy

**Files:** Create `internal/timemachine/report.go`, `report_test.go`.

**Consumes:** Task 2.

**Produces:**
```go
type IPRow struct{ IP string; Requests, Refused, Peak int; Country string; LikelyCustomer bool }
type Hour struct{ At time.Time; Passed, Refused int }
type Report struct{ Assessed, Unassessed, Refused, RefusedIPs int; Hours []Hour; Top []IPRow; Compare []Point; Accuracy *Accuracy }
type Point struct{ RPS, Refused, IPs int }
type Accuracy struct{ Logged, Simulated, Matched, Missed, Extra int } // Matched/Missed/Extra count IPs
type Facts interface{ Suspicious(ip string) bool; Country(ip string) string }
func Summarize(reqs []Request, v Verdicts, unassessed int, f Facts) Report
func CompareAccuracy(reqs []Request, v Verdicts, logged map[netip.Addr]int) *Accuracy // nil when logged is empty
```
`Top` holds 100 IPs, most refused first. `LikelyCustomer` needs all of: at least 10 requests, at least 80% answered 2xx or 3xx, `!Suspicious`. `Suspicious` (implemented in Task 5) is true when the IP has a security event of severity medium or higher, or `GetIPIntel` marks it malicious. `Compare` holds 0.5x, 1x and 2x of the asked limit and is filled by the caller.

- [ ] **Step 1: Tests.** `TestLikelyCustomer` table: 9 requests no; 10 with 8 OK yes; 10 with 7 OK no; suspicious no. `TestTopCappedAndOrdered`: 150 IPs give 100 rows, descending. `TestHours`: two hours, passed plus refused equals assessed. `TestAccuracy`: one matched, one missed, one extra IP.
- [ ] **Step 2: Run.** Expected: FAIL, undefined `Summarize`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: summarise simulation results`.

### Task 4: Job runner

**Files:** Create `internal/timemachine/job.go`, `job_test.go`.

**Consumes:** Tasks 1-3.

**Produces:**
```go
type Spec struct{ Kind string /* "rate" | "block" */; Pool string; RPS int; ExcludeStatic bool; Block []netip.Prefix; Since, Until time.Time; ActiveRPS int; ActiveSince time.Time }
type Job struct{ ID string; Spec Spec; State string /* running|done|failed|cancelled */; Progress int /* percent of files */; Err string; Report *Report; Files []haproxylog.ArchiveFile }
type Runner struct{ LogPath string; Allow func() []netip.Prefix; HostMap func() map[string]bool; Facts Facts; MaxRequests int /* 2000000 */; Timeout time.Duration /* 10 min */ }
var ErrBusy = errors.New("another simulation is running")
func (r *Runner) Start(s Spec) (string, error)
func (r *Runner) Get(id string) (Job, bool)  // returns a copy
func (r *Runner) List() []Job                // newest first, at most 5
func (r *Runner) Cancel(id string)
```
For `rate`, only lines with `Backend == Spec.Pool` are kept, including past 429s, and hosts in `HostMap` are dropped. Accuracy runs only when `ActiveRPS > 0`: simulate `ActiveRPS` from `ActiveSince` and compare with lines that have status 429 and server `<NOSRV>`.

- [ ] **Step 1: Tests** on a temp log. `TestJobDone` (refused count and three `Compare` points), `TestJobBusy` (`ErrBusy`), `TestJobTooLarge` (`MaxRequests: 3` fails with "rentang lebih pendek"), `TestJobCancel`, `TestJobKeepsFive`, `TestJobEmptyPool` (done, `Report.Assessed == 0`), `TestJobHostMapExcluded`.
- [ ] **Step 2: Run.** Expected: FAIL, undefined `Runner`.
- [ ] **Step 3: Implement.** One goroutine per job, state behind one mutex, `context.WithTimeout`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: run one traffic simulation at a time`.

### Task 5: Page and routes

**Files:** Create `internal/web/timemachine.go`, `timemachine_test.go`, `cmd/haproxy-gui/templates/timemachine.html`. Modify `cmd/haproxy-gui/routes.go` (next to `/api/policy/replay`), `cmd/haproxy-gui/static/app.css`, the Pusat Keamanan template and the pool rate limit form (one link each).

**Consumes:** `timemachine.Runner`, `PoolService.load()`, `store.ListSecurityEvents`, `store.GetIPIntel`, the existing GeoIP lookup.

**Produces:** the four routes; `GET /security/simulate?pool=&rps=&id=` prefills the form and shows job `id`.

The page has: the form (pool, limit, exclude static, or IP list; range), the available log range and skipped files, progress with a cancel button and `<meta http-equiv="refresh" content="3">` while running, three totals, the hourly chart as SVG `rect` elements, the top IP table, the 0.5x/1x/2x line, accuracy or "akurasi belum bisa dinilai", the unassessed percentage, and the two limits from spec 3.5. **Terapkan** links to the existing rate limit or blocklist form with values filled in, only for `manage_config`. `ActiveSince` is the last rate limit apply for that pool in the audit log.

- [ ] **Step 1: Tests.** `TestSimulatePostStarts` (303 to `?id=`), `TestSimulateBusy409`, `TestSimulateNeedsCSRF`, `TestSimulateRejectsBadInput` (rps 0, bad CIDR, since after until: 400), `TestSimulateEmptyShowsNoData` (body has "tidak ada data"), `TestTerapkanHidden` (viewer role; prefix `0.0.0.0/0`), `TestSimulateNoInlineStyle`.
- [ ] **Step 2: Run** `t.sh ./internal/web/ ./cmd/haproxy-gui/`. Expected: FAIL.
- [ ] **Step 3: Implement.** Add i18n keys only where the neighbouring page already uses `t`.
- [ ] **Step 4: Run.** Expected: PASS. Then view the page in the local preview, light and dark.
- [ ] **Step 5: Commit** `feat: add the traffic time machine page`.

### Task 6: Detector thresholds

**Files:** Modify `internal/timemachine/job.go`, `internal/web/timemachine.go`, `timemachine.html`, tests.

**Consumes:** `security.Replay(lines []haproxylog.Line, thr security.Thresholds) []security.Detection`.

**Produces:** `Spec.Kind == "detect"` with `Spec.Thresholds security.Thresholds`; `Report.Detections []DetectionRow{Rule, Subject string; Count int}`.

- [ ] **Step 1: Tests.** `TestJobDetect`: a lowered threshold raises a detection that the default does not. `TestJobDetectOneDay`: a range over 24 h fails with a message.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement,** capped at 200,000 lines. The form lists the `Thresholds` fields with their defaults.
- [ ] **Step 4: Run** `t.sh ./...`. Expected: all packages ok.
- [ ] **Step 5: Commit** `feat: try detector thresholds on old traffic`.

### Task 7: Check against a real HAProxy

**Files:** Temporary files under `.superpowers/` only.

- [ ] **Step 1:** For `haproxy:2.8` and `haproxy:3.4`, apply the block from `haproxycfg.SetRateLimit` (rps 20) with layer marks, send 200 requests over 30 s, and capture the log.
- [ ] **Step 2:** Feed that log to `timemachine.RateLimit`. Expected: simulated 429 count within 5% of HAProxy's.
- [ ] **Step 3:** If outside 5%, fix the counter in `ratelimit.go`, add the failing case as a unit test, and rerun.
