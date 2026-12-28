# Ringkasan dan Serangan (Tahap 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Halaman Ringkasan dan Serangan menampilkan permintaan per lapisan penolak, dengan rekap 7 hari.

**Architecture:** Aturan tolak buatan GUI menulis `txn.gui_layer`; `log-format` frontend publik mencatatnya di baris log. Pengumpul `internal/rollup` membaca baris baru tiap menit ke SQLite. Kedua halaman membaca tabel rekap itu.

**Tech Stack:** Go (stdlib, html/template), SQLite yang sudah ada, HAProxy 2.8.12 dan 3.4.10. Tanpa dependensi baru.

**Spec:** `docs/superpowers/specs/2026-12-28-gui-ringkasan-serangan-design.md`

## Global Constraints

- Angka hanya dari log server. Lapisan yang belum ada: abu-abu "Belum aktif", tanpa angka.
- Keputusan tolak/lolos tidak boleh berubah. Penanda hanya mencatat.
- Rekap disimpan 7 hari. Daftar teratas maksimal 200 nilai per daftar, sisanya "lainnya". Kejadian maksimal 2.000 kelompok per jam.
- Tema bawaan gelap, tanpa framework JavaScript baru, tanpa atribut `style=` baru, warna lewat token, grafik SVG dari server.
- Tanpa geser samping pada 1280 px dan 375 px, kedua tema.
- `/security` dan CSV: `view_security`. `/` semua peran; daftar IP, kejadian langsung, dan tautan Serangan hanya `view_security`.
- Tes di Docker: `bash .superpowers/sdd/t.sh <paket>`; lulus = baris `ok`, tanpa `FAIL`.

## Review Focus

1. Pengunjung mengirim header atau path berisi `gui=ip/1.2.3.4`: diabaikan. (Task 2)
2. Edit atau hapus batas laju setelah penanda terpasang: config tidak rusak. (Task 1)
3. Log dirotasi saat GUI mati: tidak ada hitungan ganda, sisa file lama terbaca. (Task 4)
4. Baris log setengah tertulis di ujung file: dibaca utuh pada putaran berikutnya. (Task 4)
5. Path berisi `=cmd|...` di unduhan CSV: diberi awalan petik. (Task 6)

---

### Task 1: Penanda lapisan di haproxy.cfg

**Files:**
- Create: `internal/haproxycfg/layers.go`, `layers_test.go`
- Modify: `internal/haproxycfg/edit.go` (`SetRateLimit`, `RemoveRateLimit`), `internal/waf/snippets.go` (`Installed`), `internal/waf/snippets_test.go`

**Interfaces — Produces:**
- `EnsureLayerMarks(content string, frontends []string) (string, error)`
- `StripLayerMarks(content string) string`
- `HasLayerMarks(content string) bool`

Setiap baris yang ditambah diakhiri ` # haproxy-gui:layer`. `Ensure` = `Strip` lalu sisipkan.

Di tiap frontend yang diberikan, sebelum baris `http-request`/`filter`/`use_backend`/`default_backend` pertama:

```
log-format "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs gui=%[var(txn.gui_layer)]/%[var(txn.gui_ip)] %{+Q}r"
http-request set-var(txn.gui_ip) req.hdr_ip(CF-Connecting-IP) if { src <CloudflareCIDRs> }
```

Sebelum tiap baris tolak, dengan kondisi yang sama persis: `http-request set-var(txn.gui_layer) str(<kode>) if <kondisi>`.

| Baris | Kode |
|---|---|
| `deny` di blok `haproxy-gui:blocklist` | `ip` |
| `deny deny_status 403` blocklist di blok batas laju | `ip` |
| `deny`/`tarpit` 429 di blok batas laju | `lim` |
| `return` dan `deny` di blok `haproxy-gui:traps` | `bot` |
| baris `haproxy-gui:waf deny` | `waf` |
| di blok WAF, sesudah `send-spoe-group`: `if <WAFDenyBase>` | `waflog` |

- [ ] **Step 1: Tulis tes yang gagal** (`layers_test.go`)
  - `TestLayerMarksEveryDeny`: config dengan keempat blok (dibangun lewat `EnsureBlocklistDeny`, `SetRateLimit`, `SetTraps`, `SetWAF`+`SetWAFBlock`); setiap baris `deny`/`tarpit`/`return` GUI didahului baris `str(<kode>)` berkondisi sama.
  - `TestLayerMarksIdempotentAndReversible`: `Ensure(Ensure(x)) == Ensure(x)`; `Strip(Ensure(x)) == x`, juga untuk `x` ber-CRLF.
  - `TestLayerMarksLeaveOtherFrontends`: `https_gui_in` dan `stats` tidak berubah.
  - `TestLayerMarksRefuseCustomLogFormat`: frontend dengan `log-format` sendiri mengembalikan error.
  - `TestRateLimitEditsAfterMarks`: `RemoveRateLimit(Ensure(x), pool)` dan `SetRateLimit(Ensure(x), …)` menghasilkan teks yang sama dengan tanpa penanda.
  - `TestInstalledIgnoresLayerLine` (paket waf): config mode deteksi berpenanda memberi `Blocking == false`.
- [ ] **Step 2: Jalankan** `bash .superpowers/sdd/t.sh ./internal/haproxycfg/ ./internal/waf/` — Expected: FAIL, `EnsureLayerMarks` belum ada.
- [ ] **Step 3: Implementasi.** `SetRateLimit`/`RemoveRateLimit`: `content = StripLayerMarks(content)` sebelum `Parse`. `Installed`: kasus deny mensyaratkan `strings.HasPrefix(line, "http-request deny")`.
- [ ] **Step 4: Jalankan lagi** — Expected: `ok` kedua paket.
- [ ] **Step 5: Uji di HAProxy asli, 2.8 dan 3.4.** Perlu image Docker `haproxy:2.8` dan `haproxy:3.4`; **minta izin unduh dulu**. Jalankan config hasil `Ensure` (backend diganti server tiruan, log ke stdout), kirim permintaan yang ditolak, dicatat, dan lolos.
  Expected: `haproxy -c` lulus; baris log memuat `gui=ip/-`, `gui=lim/-`, `gui=-/-`; status sama dengan config tanpa penanda. Bila `gui=` atau urutannya tidak seperti itu di salah satu versi, **berhenti** dan bahas (syarat spec).
- [ ] **Step 6: Commit** `feat: mark which layer refused a request`

### Task 2: Parser membaca penanda

**Files:** Modify `internal/haproxylog/reader.go`; Test `reader_test.go`

**Interfaces — Produces:** `Line.Layer string` ("" bila tanpa penanda), `Line.Visitor string` (alamat Cloudflare bila ada, selain itu `ClientIP`; sudah `CanonicalIP`).

`httplogRE` menerima, sesudah blok `{…}` request dan opsional blok `{…}` response: `(?:gui=([a-z-]+)/(\S+)\s+)?"`. Posisi ini mendahului request, jadi isi kiriman pengunjung tidak bisa menempatinya.

- [ ] **Step 1: Tes gagal** `TestParseLayerMark`: `gui=lim/-` → Layer `lim`, Visitor = ClientIP; `gui=-/203.0.113.9` → Layer "", Visitor `203.0.113.9`; baris lama tanpa `gui=` → semua field lama sama; User-Agent `gui=ip/1.2.3.4` dan path `/x?gui=ip/1.2.3.4` → Layer "".
- [ ] **Step 2: Jalankan** `t.sh ./internal/haproxylog/` — Expected: FAIL, field belum ada.
- [ ] **Step 3: Implementasi.**
- [ ] **Step 4: Jalankan** — Expected: `ok`.
- [ ] **Step 5: Commit** `feat: read the layer mark from the access log`

### Task 3: Tombol pasang dan cabut

**Files:** Create `internal/web/layers_actions.go`, `layers_actions_test.go`; Modify `pool_actions.go` (`applyConfig`), `cmd/haproxy-gui/routes.go`

**Interfaces — Consumes:** Task 1, `BlocklistFrontends`. **Produces:** `POST /api/layers/enable`, `POST /api/layers/disable` (`requireAuth, requireManageConfig, auth.RequireCSRF`).

`applyConfig`: bila `HasLayerMarks(updated)`, jalankan `EnsureLayerMarks` sebelum `Validate` (aturan baru ikut berpenanda). Cabut memakai `StripLayerMarks` dan melewati penambahan itu. Polanya meniru `BlocklistEnforce`.

- [ ] **Step 1: Tes gagal:** enable menerapkan config berpenanda; enable kedua tidak menerapkan apa pun; disable mengembalikan teks asal; perubahan batas laju sesudah enable tetap berpenanda.
- [ ] **Step 2: Jalankan** `t.sh ./internal/web/ ./cmd/haproxy-gui/` — Expected: FAIL.
- [ ] **Step 3: Implementasi.**
- [ ] **Step 4: Jalankan** — Expected: `ok`.
- [ ] **Step 5: Commit** `feat: turn layer logging on and off from the GUI`

### Task 4: Pengumpul rekap

**Files:** Create `internal/store/rollup.go`, `internal/rollup/rollup.go`, tes keduanya; Modify `internal/store/store.go` (schema), `internal/retention/retention.go`, `cmd/haproxy-gui/main.go`

**Interfaces — Produces:**
- Tabel `rollup_counts(bucket, site, layer, outcome, n)` (bucket 5 menit), `rollup_top(hour, site, dim, value, outcome, layer, n)`, `rollup_events(bucket, site, ip, layer, path, outcome, n, last)`, `rollup_state(file_id, offset, marks_since)`.
- `outcome`: `denied` (layer ip/lim/bot/waf), `logged` (waflog), `passed` (tanpa layer).
- `dim`: `ip`, `network`, `country`, `page`, `rule` (`<layer>/<backend>`). Sites dihitung dari `rollup_counts`.
- `type Query struct{ From, To time.Time; Site, Layer, Outcome, IP, Path, Country, Network string }`
- `Store.Counts(Query)`, `Store.Top(dim string, Query, limit int)`, `Store.Events(Query, limit int)`, `Store.SaveRollup(batch, state)` (satu transaksi), `Store.PruneRollups(before time.Time) (int64, error)`
- `type Collector struct{ LogPath string; Store …; Geo geoLookup; Frontends []string }`, `func (c *Collector) Run(ctx)`, `func (c *Collector) Tick() (more bool, err error)`

Identitas file = hash baris pertama. Bila berbeda dari state, cari `LogPath*` yang cocok, habiskan dari offset, lalu mulai file baru dari 0. Offset hanya maju sampai `\n` terakhir. Satu `Tick` membaca paling banyak 50.000 baris; `more` memicu jeda 1 detik. Hanya frontend di `Frontends` (buang akhiran `~`). State dan hitungan ditulis dalam transaksi yang sama.

- [ ] **Step 1: Tes gagal:** baca bertahap (tick kedua tanpa baris baru tidak menambah); restart (Collector baru, DB sama); rotasi ke `.1` dan `-20261228`; baris tanpa `\n` baru terhitung setelah dilengkapi; frontend `https_gui_in` diabaikan; nilai ke-201 masuk "lainnya" dan jumlah total tetap; `PruneRollups` menghapus yang lebih tua dari 7 hari.
- [ ] **Step 2: Jalankan** `t.sh ./internal/rollup/ ./internal/store/ ./internal/retention/` — Expected: FAIL.
- [ ] **Step 3: Implementasi.** `Policy.Rollups: 7*24h` di `DefaultPolicy`.
- [ ] **Step 4: Jalankan** — Expected: `ok`.
- [ ] **Step 5: Commit** `feat: keep a seven-day rollup of refused requests`

### Task 5: Halaman Ringkasan

**Files:** Create `internal/web/summary.go`, `summary_flow.go`, tes; Create `templates/summary.html`; Modify `internal/web/dashboard.go`, `dashboard.html`, `scope.go` (rentang `7d`), `layout.html`, `static/app.css`, `static/app.js`, i18n, `routes.go`

**Interfaces — Consumes:** Task 3, 4. **Produces:** `Scope` menerima `range=7d` hanya bila halaman memintanya (`ParseScope(r, sites, "7d")`), dipakai Task 6; `GET /api/summary/live` (`view_security`).

Lapisan aktif/tidak dibaca dari config aktif (`BlocklistEnforced`, `TrapsEnabled`, `waf.Installed`, pool ber-`RateLimit`). Urutan diagram: Daftar IP, Negara dan jaringan, Batas permintaan, Bot dan AI, Cek browser, Deteksi serangan. Jeda dan `prefers-reduced-motion` menghentikan gerak. `?layer=` menyaring semua angka. Kejadian langsung: poll 5 detik ke `/api/summary/live`, pola yang sama dengan poll dashboard. Isi dashboard lama tetap di bawah.

- [ ] **Step 1: Tes gagal:** kalimat "X dari Y permintaan dihentikan"; lapisan negara dan cek browser "Belum aktif" tanpa angka; tanpa penanda muncul tombol "Aktifkan pencatatan lapisan" (hanya `manage_config`) dan tanpa rincian; viewer tidak mendapat IP, kejadian, tautan Serangan; GeoIP mati menampilkan cara mengaktifkan; rentang 1 jam menuliskan bahwa daftar teratas memakai dua jam; `?range=7d` diterima di `/`, ditolak (jadi 1h) di `/logs`; panel dashboard lama masih ada.
- [ ] **Step 2: Jalankan** `t.sh ./internal/web/ ./cmd/haproxy-gui/ ./internal/i18n/` — Expected: FAIL.
- [ ] **Step 3: Implementasi.**
- [ ] **Step 4: Jalankan** — Expected: `ok`.
- [ ] **Step 5: Commit** `feat: show the path of a request on the summary page`

### Task 6: Halaman Serangan

**Files:** Create `internal/web/attacks.go`, tes, `templates/attacks.html`; Modify `routes.go`, `nav.go`, `secops` tab, `static/app.js`

**Interfaces — Consumes:** Task 4, `Query`. **Produces:** `GET /security` (halaman baru), `GET /security/engine` (halaman kejadian lama), `GET /security/export.csv`.

Tautan lama `/security?rule=…|severity=…|status=…` dialihkan ke `/security/engine` dengan query yang sama. Filter: `site, path, ip, country, network, layer, outcome, preset` (`waf`, `login` = path memuat `login` atau `signin`, `risk` = IP berskor tinggi, `logged`). Tab "Cek manual" memakai daftar usulan dan tombol Pusat Keamanan yang sudah ada. "Simpan tampilan" menyimpan query string di localStorage. "Diperiksa" tidak ditampilkan.

- [ ] **Step 1: Tes gagal:** kalimat "N permintaan dalam M kejadian"; tiap filter dan preset; nilai filter tak dikenal → 400; CSV berkolom waktu, IP, negara, domain, path, lapisan, hasil, jumlah; sel berawalan `=`, `+`, `-`, `@` diberi `'`; tanpa `view_security` → 403 untuk halaman dan CSV; `/security?status=open` dialihkan; `/security/events/{id}` tetap jalan.
- [ ] **Step 2: Jalankan** `t.sh ./internal/web/ ./cmd/haproxy-gui/` — Expected: FAIL.
- [ ] **Step 3: Implementasi.**
- [ ] **Step 4: Jalankan** — Expected: `ok`.
- [ ] **Step 5: Commit** `feat: list refused requests on the attacks page`

### Task 7: Pemeriksaan akhir

- [ ] **Step 1:** `t.sh ./...` — Expected: semua paket `ok`.
- [ ] **Step 2:** Ukur `Tick` pada 200.000 baris — Expected: tiap putaran di bawah 3 detik.
- [ ] **Step 3:** Lihat `/` dan `/security` di browser pada 1280 px dan 375 px, gelap dan terang — Expected: tidak ada geser samping.
- [ ] **Step 4:** `bash release.sh`; pengguna memasang di server 2, menekan "Aktifkan pencatatan lapisan", memblokir IP uji, memicu batas laju dan jebakan — Expected: angka naik pada lapisan yang benar. Server 1 hanya setelah pengguna menyetujui.
