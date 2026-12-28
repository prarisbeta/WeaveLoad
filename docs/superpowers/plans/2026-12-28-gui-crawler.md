# Atur Bot Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Operator melihat crawler yang datang dan memilih per bot: Izinkan, Catat, atau Tolak.

**Architecture:** Satu blok bertanda di frontend publik mencocokkan `User-Agent` dengan dua file daftar, memakai pola blokir negara. Halaman `/security/bots` menulis kedua file lalu menerapkan konfigurasi; pengumpul rekap menghitung per bot.

**Tech Stack:** Go (html/template, SQLite), HAProxy 2.8 dan 3.4.

**Spec:** `docs/superpowers/specs/2026-12-28-gui-crawler-design.md`

## Global Constraints

- Tanpa pilihan operator, `haproxy.cfg` tidak berubah.
- Lapisan `bot` (Tolak) dan `botlog` (Catat). Kode `bot` sudah dipakai jebakan bot; keduanya digabung di "Bot dan AI".
- File: `/etc/haproxy/maps/bot_deny.lst` dan `bot_log.lst`, mode 664 `root:haproxy`.
- Dikecualikan: daftar izin dan `/.well-known/acme-challenge/`; lewat Cloudflare dinilai dari `CF-Connecting-IP`.
- Melihat `view_security`, mengubah `manage_config`, POST dengan CSRF. Tanpa atribut `style`.
- Tes: `bash .superpowers/sdd/t.sh <paket>`.

## Review Focus

1. `User-Agent` dengan huruf campuran atau token di tengah teks panjang: tetap cocok, di HAProxy dan di pengumpul. (Task 1, 3)
2. Daftar `bot_log.lst` kosong sementara `bot_deny.lst` terisi (dan sebaliknya): `haproxy -c` lolos dan tidak ada permintaan yang cocok dengan daftar kosong. (Task 2)
3. `haproxy -c` atau reload gagal: kedua file daftar kembali seperti semula. (Task 4)
4. Formulir dikirim dengan nama bot atau tindakan yang tidak dikenal: ditolak, tidak ada yang berubah. (Task 4)
5. Konfigurasi dipulihkan atau diedit tangan sehingga blok hilang: halaman menampilkan keadaan nyata, bukan pilihan tersimpan. (Task 4)

---

### Task 1: Googlebot dan Bingbot

**Files:** Modify `internal/security/crawler/crawler.go`, `crawler_test.go`

**Interfaces — Produces:** `crawler.Known()` berisi 16 entri; `ByUA` mengenali keduanya.

- [ ] **Step 1: Tes gagal** `TestByUASearchEngines`: `"Mozilla/5.0 (compatible; Googlebot/2.1)"` → `Googlebot`, `"compatible; BingBot/2.0"` → `Bingbot`; `VerifyDomains` masing-masing `.googlebot.com`, `.google.com` dan `.search.msn.com`.
- [ ] **Step 2:** `t.sh ./internal/security/...` — Expected: FAIL.
- [ ] **Step 3:** Tambahkan dua entri (`UAToken` `googlebot`, `bingbot`).
- [ ] **Step 4:** Expected: `ok`.
- [ ] **Step 5: Commit** `feat: recognise Googlebot and Bingbot`

### Task 2: Blok HAProxy

**Files:** Create `internal/haproxycfg/crawlers.go`, `crawlers_test.go`; Modify `internal/haproxycfg/layers.go`, `internal/cfgfile/cfgfile.go`, `deploy/install.sh`, `deploy/apply-release.sh`

**Interfaces — Produces:**
- Konstanta `CrawlerBegin = "# haproxy-gui:crawlers begin"`, `CrawlerEnd`, `CrawlerDenyFile`, `CrawlerLogFile`.
- `func SetCrawlerBlock(content string, frontends []string, deny, watch bool) (string, error)` — keduanya false mencabut blok; baris tolak hanya bila `deny`, baris `set-var(txn.gui_layer) str(botlog)` hanya bila `watch`.
- `func CrawlerBlock(content string) (deny, watch bool)`.

- [ ] **Step 1: Tes gagal** (meniru `geo_test.go`): sisip sekali dan idempoten; semua frontend HTTP publik, `mode tcp` dilewati; posisi sebelum `use_backend`; cabut mengembalikan teks asli; cocok `req.hdr(user-agent) -i -m sub -f`; dua varian IP (`src` dan `req.hdr_ip(CF-Connecting-IP)`) dengan pengecualian allowlist dan ACME; `CrawlerBlock`; `EnsureLayerMarks` memberi `str(bot)` pada baris tolak di blok ini.
- [ ] **Step 2:** `t.sh ./internal/haproxycfg/` — Expected: FAIL.
- [ ] **Step 3: Implementasi;** nama acl `gui_bot_cf`. Di `layers.go`, `CrawlerBegin` menyetel blok `"bot"` dan `CrawlerEnd` menutupnya.
- [ ] **Step 4:** Expected: `ok`. Tambahkan dua file ke `cfgfile.StandardMapFiles` dan skrip pasang (seperti `geo_block.lst`).
- [ ] **Step 5:** `haproxy -c` di image `haproxy:2.8` dan `haproxy:3.4` pada hasil sisipan `tuning/haproxy.cfg`, sekali dengan satu file kosong. Expected: `Configuration file is valid`. Uji satu permintaan: `User-Agent: GPTBot` → 403, `curl/8` → bukan 403.
- [ ] **Step 6: Commit** `feat: an HAProxy rule that logs or denies chosen crawlers`

### Task 3: Hitungan per bot

**Files:** Modify `internal/rollup/rollup.go`, `rollup_test.go`, `internal/web/attacks.go`, `internal/web/summary.go`, `summary_test.go`

**Interfaces — Consumes:** `crawler.ByUA`, `haproxycfg.CrawlerBlock`. **Produces:** `rollup_top` dimensi `bot`, nilai = `Crawler.Name`.

- [ ] **Step 1: Tes gagal:** `TestCollectBots` (baris log dengan header `{a.id|Mozilla GPTBot/1.0}` → `Top("bot")` = GPTBot 1; baris tanpa header → kosong; `gui=botlog/` → outcome `logged`); `attackLayers` menerima `botlog`; `layerStates` memberi `bot` = `on` untuk blok tolak, `watch` untuk catat saja.
- [ ] **Step 2:** `t.sh ./internal/rollup/ ./internal/web/` — Expected: FAIL.
- [ ] **Step 3: Implementasi;** `botlog` ikut kasus `logged` di `aggregate.add`. Jebakan bot aktif tetap membuat `bot` = `on`.
- [ ] **Step 4:** Expected: `ok`.
- [ ] **Step 5: Commit** `feat: count requests per crawler`

### Task 4: Halaman Bot

**Files:** Create `internal/web/crawlers.go`, `crawlers_test.go`, `cmd/haproxy-gui/templates/bots.html`, `cmd/haproxy-gui/bots_page_test.go`; Modify `routes.go`, `internal/web/nav.go`, `internal/i18n/i18n.go`, `inline_style_test.go`

**Interfaces — Consumes:** Task 1–3; `PoolService.applyConfig`, `publicFrontends`, `writeList`, `errApplied`.
**Produces:** `type CrawlerPage struct{ Service *PoolService; Settings GeoSettings; Rollup RollupReader; Templates *template.Template; DenyPath, LogPath string; Now func() time.Time }` dengan `Page` (`GET /security/bots`) dan `Save` (`POST /api/bots`). Pilihan disimpan di setting `crawlers` sebagai JSON `map[nama]"log"|"deny"`.

Formulir: satu `select` per bot bernama `bot:<Nama>`, nilai `allow`, `log`, `deny`. Menyetel Googlebot atau Bingbot ke `deny` butuh kotak centang `confirm_search=1`, tanpa itu ditolak. File daftar berisi `UAToken` per baris. Pola tulis-terapkan-kembalikan mengikuti `GeoBlock.install`, termasuk `Service.mu`.

- [ ] **Step 1: Tes gagal:** simpan menulis kedua file dan blok; semua `allow` mencabut blok; nama atau tindakan tidak dikenal ditolak; Googlebot `deny` tanpa konfirmasi ditolak; apply gagal mengembalikan kedua file; halaman menampilkan tindakan dari blok nyata (blok hilang → semua "Izinkan" dengan keterangan); angka 24 jam dan 7 hari; tanpa `capture request header User-Agent` di konfigurasi, angka diganti keterangan; rekap gagal → pesan galat; `manage_config` untuk POST, `view_security` untuk GET; templat tanpa `style=`; menu `bots` di grup Keamanan.
- [ ] **Step 2:** `t.sh ./internal/web/ ./internal/i18n/ ./cmd/haproxy-gui/` — Expected: FAIL.
- [ ] **Step 3: Implementasi;** kalimat bahwa `User-Agent` mudah dipalsukan dan catatan tanda lapisan mati ada di halaman.
- [ ] **Step 4:** Expected: `ok`; lalu `t.sh ./...`.
- [ ] **Step 5:** Browser dengan halaman yang dirender ke file: 1280 dan 375 px, `scrollWidth == innerWidth`.
- [ ] **Step 6: Commit** `feat: allow, log or deny each crawler`, lalu `bash release.sh`.
