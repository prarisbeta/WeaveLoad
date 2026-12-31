# Country and network rules per pool: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `/security/geo` holds several country/ASN rules at once, each with its own action and pool scope, that can be added, edited and deleted one by one.

**Architecture:** `haproxycfg` turns a slice of rules into fenced blocks: all-pool rules in the public frontends, pool rules at the top of that pool's backend. `web` keeps the rules as one JSON setting, gives each `list` rule its own map file, and applies every change with the existing validate, apply and restore path.

**Tech Stack:** Go, `html/template`, HAProxy 2.8 and 3.4, SQLite settings table, `cmd/haproxy-gui/static/app.js`.

**Spec:** `docs/superpowers/specs/2026-12-31-geo-aturan-per-pool-design.md`

## Global Constraints

- `action` is `deny` (403) or `log`. `match` is `list` or `rest`. `rest` is allowed only with `log`.
- At most 20 rules. At most 1,000,000 IP ranges across all rules.
- Rule `id` is a number that is never used again.
- List file per `list` rule: `geo_<id>.lst`, next to `GeoFile`. A list file is never deleted: a config snapshot may still name it, and `haproxy -c` fails on a missing file.
- Empty `pools` means all pools. A rule whose pools are all gone stays inactive; it never becomes all pools.
- `mode tcp` pools and the GUI backend never get rules.
- In a backend the block goes before the first `http-request`, `http-response`, `filter`, `server` or `server-template`.
- Keep the allowlist, ACME and `CF-Connecting-IP` exceptions.
- Order inside one block: `rest` log, `list` log, deny.
- UI text is Indonesian. No new inline `style=` (`cmd/haproxy-gui/inline_style_test.go`).
- Tests: `timeout 590 bash .superpowers/sdd/t.sh ./... > /tmp/s.txt 2>&1`, then `rtk proxy grep -E '^FAIL|^--- FAIL|vet:' /tmp/s.txt` must print nothing and `rtk proxy grep -c '^ok' /tmp/s.txt` must print 47. `t.sh` exits 0 even on failure.
- `internal/web/labels.go`, `cmd/haproxy-gui/static/app.css` and `cmd/haproxy-gui/inline_style_test.go` hold uncommitted changes from earlier work. Stage only this feature's hunks.
- Commit messages end with `Co-Authored-By: Claude Sonnet 5.6 <noreply@anthropic.com>`.

## Review Focus

- A stored `geo_rules` value that cannot be read: the page shows an error and no save or rebuild touches the config. It must never count as "no rules" (Task 2).
- Cache or rate limit is switched on for a pool that already has a geo rule: the geo block stays before `cache-use` (Task 1).
- The pool config has no `mode` line, so it is tcp: the page does not offer that pool (Task 1).
- Two admins edit, or an edit arrives for a rule already deleted: the save is refused, no rule is created (Task 3).
- Delete while the GeoIP database is not loaded: delete still works, because it builds no list (Task 3).

---

### Task 1: Config generator

**Files:**
- Modify: `internal/haproxycfg/geo.go`, `internal/haproxycfg/cache.go` (`sectionMode` must also stop at a `listen` section)
- Test: `internal/haproxycfg/geo_rules_test.go` (new)

**Interfaces:**
- Consumes: `stripFenced`, `insertFenced`, `frontendRange`, `sectionHeader`, `directive`, `sectionMode`, `acmeLines`, `notACME`, `allowlistFile`, `Parse(content).Pools`.
- Produces:
  - `type GeoRule struct { ID int; Action, Match string; Pools []string; File string }` with json tags `id`, `action`, `match`, `pools,omitempty`, `-`
  - `func SetGeoRules(content string, frontends []string, rules []GeoRule) (string, error)`
  - `func GeoPools(content string, frontends []string) []string` (pools that may get a rule, in config order)
  - `func GeoApplied(content string) map[int][]string` (rule id to the sections that carry it)
  - `GeoMode` unchanged. `SetGeoBlock` stays until Task 3.

- [ ] **Step 1: Write the failing tests**

```go
const geoCfg = `defaults
    mode http

frontend https_gui_in
    bind :9443
    default_backend gui

frontend http_in
    bind :80
    use_backend api if { path_beg /api }
    default_backend web

backend web
    balance roundrobin
    server a 10.0.0.2:80 check

backend api
    http-request set-header X-A 1
    server b 10.0.0.3:80 check

backend raw
    mode tcp
    server c 10.0.0.4:25

backend gui
    server g 127.0.0.1:9900
`

var (
	denyWeb = GeoRule{ID: 1, Action: "deny", Match: "list", Pools: []string{"web"}, File: "/m/geo_1.lst"}
	logAll  = GeoRule{ID: 2, Action: "log", Match: "list", File: "/m/geo_2.lst"}
	restAll = GeoRule{ID: 3, Action: "log", Match: "rest"}
)
```

`front := []string{"http_in"}`. `section(out, header)` is a test helper returning the text from that header line to the next section header.

- `TestSetGeoRulesPlacement`: for `{denyWeb, logAll}`, `section(out,"backend web")` contains `deny_status 403` and `/m/geo_1.lst`; `section(out,"frontend http_in")` contains `/m/geo_2.lst` and not `geo_1`; `backend api`, `backend raw`, `backend gui`, `frontend https_gui_in` contain no `GeoBegin`.
- `TestSetGeoRulesSeveralPools`: `Pools: []string{"web","api"}` puts the block in both, and in `api` before `set-header`.
- `TestSetGeoRulesOrder`: rules given as `{deny, list log, rest log}`, all pools. Index of the `# geo rule 3` comment < `# geo rule 2` < `# geo rule 1`.
- `TestSetGeoRulesRest`: the `rest` block has `set-var(txn.gui_layer) str(geolog) if !gui_geo_cf !{ src -f /etc/haproxy/maps/allowlist_ip.lst } !{ var(txn.gui_acme) -m bool }` and the `gui_geo_cf` variant on `req.hdr_ip(CF-Connecting-IP)`; `Action: "deny", Match: "rest"` returns an error.
- `TestSetGeoRulesRemoveAll`: `SetGeoRules(out, front, nil) == geoCfg`, also for a CRLF copy; a second apply of the same rules returns the same text.
- `TestSetGeoRulesMissingPool`: `Pools: []string{"gone"}` leaves `geoCfg` unchanged, no error. `Pools: []string{"raw","gui"}` also.
- `TestGeoPools`: `GeoPools(geoCfg, front)` equals `[]string{"web","api"}`; with `defaults` mode line removed it is empty.
- `TestGeoApplied`: for `{denyWeb, logAll}` it equals `map[int][]string{1: {"web"}, 2: {"http_in"}}`.
- `TestGeoRulesBeforeCache`: apply `denyWeb`, then `SetCache(out, "web", CacheSpec{...})` with the spec the existing cache tests use; `GeoEnd` index < `cache-use` index. Then apply the rules again on that result; same ordering. Do the same with `SetRateLimit`: apply the geo rules after it, `GeoEnd` comes before the rate limit lines' `deny`.
- `TestGeoRulesLayerMarks`: `EnsureLayerMarks(out, front)` puts `str(geo) if ` immediately before each deny line in `backend web`.

- [ ] **Step 2: Run tests, expect compile failure** (`undefined: GeoRule`).

- [ ] **Step 3: Implement the four exports**

Block lines, in this order: `GeoBegin`, `acl gui_geo_cf src <CloudflareCIDRs>`, `acmeLines`, then for each rule `# geo rule <id>` plus its two `http-request` lines, `GeoEnd`. Indent eight spaces and keep CRLF, as `insertFenced` does.

`SetGeoRules` strips all fences first. Frontend blocks go through `insertFenced(..., BlocklistEnd)`; backend blocks are inserted before the first of the five directives. It returns an error for an unknown action or match, and for `deny` with `rest`.

A pool is eligible when its section mode is `http`, it has a `server` or `server-template` line, and it is not named by `use_backend` / `default_backend` of a non-public frontend only (that is the GUI backend).

- [ ] **Step 4: Run all tests, expect pass.**
- [ ] **Step 5: Commit** `feat: country rules per pool in the config generator`

---

### Task 2: Rule store and migration

**Files:**
- Create: `internal/web/geo_rules.go`
- Test: `internal/web/geo_rules_test.go`

**Interfaces:**
- Consumes: `haproxycfg.GeoRule`, `GeoBlockSetting`, `GeoSettings`, `store.ErrNotFound`, `memSettings` from `geoblock_test.go`.
- Produces:
  - `type GeoRuleSetting struct { haproxycfg.GeoRule; Countries []string; ASNs []uint; Ranges int }` (json `countries`, `asns`, `ranges`)
  - `type GeoRules struct { NextID int; Legacy bool; Rules []GeoRuleSetting; BuiltAt time.Time; Error string }` (json `next_id`, `legacy`, `rules`, `built_at`, `error`)
  - `const geoRulesKey = "geo_rules"`
  - `func (g *GeoBlock) rules() (GeoRules, error)`
  - `func (g *GeoBlock) keepRules(GeoRules) error`
  - `func (g *GeoBlock) listFile(all GeoRules, id int) string`

- [ ] **Step 1: Write the failing tests**

- `TestGeoRulesEmpty`: no settings at all gives `NextID == 1`, no rules, no error.
- `TestGeoRulesMigration`: `settings["geo_block"] = {"mode":"deny","countries":["ID"],"asns":[64500],"ranges":2}` gives one rule `{ID:1, Action:"deny", Match:"list", Pools:nil, Ranges:2}` with those countries, `NextID == 2`, `Legacy == true`, and `listFile(all,1) == g.ListPath`.
- `TestGeoRulesMigrationOff`: `"mode":"off"` gives no rules.
- `TestGeoRulesStoredWins`: with both keys present, `geo_rules` is returned and `listFile(all,4)` is `filepath.Join(filepath.Dir(g.ListPath), "geo_4.lst")`.
- `TestGeoRulesUnreadable`: `settings["geo_rules"] = "{"` returns an error.

- [ ] **Step 2: Run, expect compile failure.**
- [ ] **Step 3: Implement.** Only `store.ErrNotFound` means "not there"; every other read or parse error is returned. `listFile` returns `ListPath` for id 1 while `Legacy`.
- [ ] **Step 4: Run all tests, expect pass.**
- [ ] **Step 5: Commit** `feat: store several country rules and read the old setting as one`

---

### Task 3: Save, delete and rebuild

**Files:**
- Modify: `internal/web/geoblock.go`, `internal/web/labels.go`, `cmd/haproxy-gui/routes.go`, `internal/haproxycfg/geo.go` (remove `SetGeoBlock`), `internal/web/summary_test.go`, `internal/haproxycfg/acme_test.go`, `internal/haproxycfg/geo_test.go`, `cmd/haproxy-gui/geo_page_test.go`
- Test: `internal/web/geoblock_test.go` (rewrite around rules)

**Interfaces:**
- Consumes: Tasks 1 and 2.
- Produces:
  - `func (g *GeoBlock) Save(w, r)` on `POST /api/geo`; form fields `id` (empty for new), `action`, `match`, `country` (repeated), `asns`, `scope` (`all` or `pools`), `pool` (repeated)
  - `func (g *GeoBlock) Delete(w, r)` on `POST /api/geo/delete`, field `id`, same middleware chain as Save
  - `func (g *GeoBlock) Rebuild() error`
  - draft cookie `geo_draft` holds a `GeoRuleSetting`

- [ ] **Step 1: Write the failing tests**

Fixture config: `"defaults\n    mode http\n\n"` + `layersCfg` + a second backend `api` with one server, used by `http_in`. `geoForm(action, country, pools...)` builds the fields above.

- `TestGeoDenyAndLogTogether`: add deny `ID` on `web`, then log `SG` on all. Active config has both; files `geo_1.lst` and `geo_2.lst` hold their own ranges; `GeoApplied` is `{1:[web], 2:[http_in]}`. Use a fake that copies the last draft into `active` after each save.
- `TestGeoEditRule`: post `id=1` with action `log`; rule count unchanged, `GeoMode` of the config is `log`.
- `TestGeoEditMissingRule`: `id=9` gives a notice containing `aturan tidak ditemukan`; nothing saved.
- `TestGeoDelete`: delete rule 1; rule 2 remains, `geo_1.lst` still exists, next added rule gets id 3. Works with `lists.loaded = false`.
- `TestGeoSaveRefusals`, table, each leaves config and settings unchanged: `deny` + `rest`; no country and no ASN with `list`; unknown pool `gone`; `scope=pools` with no pool; a 21st rule; ranges over 1,000,000 across two rules (limit passed to `Prefixes` is `geoLimit` minus the other rules' `Ranges`).
- `TestGeoSaveOwnIP`: a `deny` rule whose ranges hold the admin IP is refused for one pool; the same as `log` is accepted; with the IP on the allowlist `deny` is accepted.
- `TestGeoSaveApplyFailureRestores`: editing rule 1 with a failing apply leaves `geo_1.lst`, settings and config as before, and reloads the old list (keep the assertions of the current test of that name).
- `TestGeoFirstSaveMovesLegacyList`: legacy setting and `geo_block.lst` with known content; saving a second rule writes `geo_1.lst` with that content, the config names `geo_1.lst`, `Legacy` is false. Works although rule 1 is not rebuilt.
- `TestRebuildNeverChangesRules`: active config has rule 1 as `log` (hand edited) while the setting says `deny`; after the database changes, the applied text equals the active text and `geo_1.lst` is new.
- `TestRebuildAllOrNothing`: two rules, `Prefixes` fails for the second; both files unchanged, `Error` set.
- `TestRebuildDoesNothingWithoutRules`, `TestRebuildAppliesOnlyWhenChanged`, `TestGeoFailedSaveKeepsChoiceInForm`, `TestGeoSaveAuditFailureAfterApplyKeepsList`: adapt the current tests.
- `TestRulesUnreadableTouchesNothing`: with `geo_rules = "{"`, Save, Delete and Rebuild leave `savedDrafts` empty.

- [ ] **Step 2: Run, expect failures.**

- [ ] **Step 3: Implement**

One shared helper, the generalisation of today's `install`:

```go
// commit writes the changed lists, applies the config and keeps next.
// lists maps path to new content; a failed apply puts every old file back.
// update=false re-applies the active text unchanged (rebuild). Caller holds Service.mu.
func (g *GeoBlock) commit(r *http.Request, next GeoRules, lists map[string][]byte, update bool, action, line string) error
```

`Save` builds ranges for the saved rule only, and runs `selfBlock` only for that rule when it is `deny`. While `Legacy`, it first adds `geo_1.lst` (bytes of `geo_block.lst`) to `lists` and clears the flag. If a rule with `scope=all` finds no public HTTP frontend, refuse with `tidak ada frontend HTTP publik yang bisa diberi aturan`.

Audit actions: `geo.rule.add`, `geo.rule.edit`, `geo.rule.delete`, `geo.block` (rebuild); add the three new labels to `labels.go` as `Tambah aturan negara`, `Ubah aturan negara`, `Hapus aturan negara`. `line` is `rule=<id> action=<a> match=<m> countries=<c> asns=<n> pools=<p|all> ranges=<r>`.

Notices: `Aturan disimpan. Menolak N rentang IP.`, `Aturan disimpan. Mencatat N rentang IP, belum ada yang ditolak.`, `Aturan disimpan. Mencatat semua permintaan.`, `Aturan dihapus.`, errors prefixed `Gagal: `.

Keep `View` compiling with the new store; Task 4 redesigns it.

- [ ] **Step 4: Run all tests, expect pass.**
- [ ] **Step 5: Commit** `feat: add, edit and delete country rules one by one`

---

### Task 4: The page

**Files:**
- Modify: `cmd/haproxy-gui/templates/geo.html`, `internal/web/geoblock.go` (`geoView`, `View`), `cmd/haproxy-gui/static/app.js`, `cmd/haproxy-gui/static/app.css`, `cmd/haproxy-gui/templates/guide.html` (its country blocking section)
- Test: `cmd/haproxy-gui/geo_page_test.go`

**Interfaces:**
- Consumes: Tasks 1 to 3.
- Produces: `geoView{Chrome; Notice, LoadError string; Rules []geoRuleRow; Form geoRuleForm; Ready, CanSave, MarksOff bool; Database, BuiltAt, Error string}` where `geoRuleRow{ID int; Action, Match string; Countries, Networks, Pools, Missing, AppliedIn []string; Ranges int}` and `geoRuleForm{ID int; Action, Match, Scope, ASNs string; Countries []geoCountry; Pools []geoPoolChoice}`. `GET /security/geo?edit=<id>` fills the form.

Read the impeccable `reference/craft-floor.md` before editing.

- [ ] **Step 1: Write the failing page tests**

- two rules render two rows with `Tolak (403)` and `Hanya catat`, `Semua pool` and the pool name;
- a rule in the config shows `Diterapkan di web`; one that is not shows `Belum diterapkan`;
- a rule naming `gone` shows `Pool tidak ada: gone`; with no pool left it also shows `Tidak aktif`;
- `?edit=2` gives a form with `name="id" value="2"` and its countries checked;
- the form offers `web` and `api`, not `gui` or a tcp pool;
- the page contains the `rest` warning `Hampir setiap permintaan akan tercatat, database tumbuh jauh lebih cepat.`;
- `RoleViewer` sees rows but no `action="/api/geo"` and no delete form;
- `Ready == false` disables the fieldset and still shows delete;
- unreadable setting shows `Aturan tersimpan tidak bisa dibaca`.

- [ ] **Step 2: Run, expect failures.**

- [ ] **Step 3: Implement**

Rule list first, form under it with the title `Tambah aturan` or `Ubah aturan #<id>`. Delete form carries `data-confirm="Hapus aturan ini? HAProxy dimuat ulang."`; save carries `data-confirm="Simpan aturan ini? HAProxy dimuat ulang."`. Countries are checkboxes in a scrolling box with a search input marked `data-filter-list="geo-countries"`; `app.js` hides labels whose text does not contain the query, and without script every country stays visible. Checked countries sort first, as today. All layout in `app.css`.

- [ ] **Step 4: Run all tests, expect pass.**
- [ ] **Step 5: Look at it.** Render with `PREVIEW_DIR=/src/.superpowers/preview` at 375, 768 and 1280 px; no horizontal scroll, search filters the list.
- [ ] **Step 6: Commit** `feat: country rule list and form on /security/geo`

---

### Task 5: Check against real HAProxy

**Files:**
- Test: `internal/haproxycfg/geo_rules_test.go` (add `TestWriteGeoSample`, which writes the config of `TestSetGeoRulesPlacement` plus layer marks and a cached pool to `$GEO_CFG_OUT`, and skips when unset)

- [ ] **Step 1:** Write the sample into `.superpowers/geo/haproxy.cfg` with list files beside it and paths pointing there.
- [ ] **Step 2:** `rtk docker run --rm -v "D:/haproxy-cni-gui/.superpowers/geo:/m" haproxy:2.8 haproxy -c -f /m/haproxy.cfg` and the same with `haproxy:3.4`. Expected: `Configuration file is valid` (warnings allowed, `ALERT` not). Pulling an image is a download: ask first if it is not present.
- [ ] **Step 3:** Run one container with that config and a tiny HTTP server behind it; with the list holding the client address, expect 403 on the denied pool, 200 on the other, and 403 again for a path that was already cached before the rule was added.
- [ ] **Step 4:** Remove `.superpowers/geo`, commit `test: sample config for haproxy -c`.

The live check from a real denied country on the two servers happens after deploy.
