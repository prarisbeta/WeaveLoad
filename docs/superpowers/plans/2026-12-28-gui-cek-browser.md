# Cek browser (Tahap 6) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Operator menyalakan cek JavaScript per domain (Mati, Catat, Cek) yang dijalankan sepenuhnya oleh HAProxy.

**Architecture:** Blok berpagar di frontend HTTP publik menghitung benih dan memeriksa jawaban dengan `sha2`; halaman cek adalah berkas `lf-file`. GUI hanya menulis blok dan tiga berkas daftar lewat jalur apply yang ada.

**Tech Stack:** Go (html/template), HAProxy 2.8 dan 3.4, JavaScript `crypto.subtle`.

**Spec:** docs/superpowers/specs/2026-12-28-gui-cek-browser-design.md

## Global Constraints

- HAProxy 2.8 dan 3.4. Tidak ada Lua, layanan baru, atau dependensi baru.
- Mati secara bawaan. Tingkat kesulitan tetap: `sha256(benih.n)` diawali `0000`.
- Cookie `gui_pow`; `Secure`, `SameSite=Lax`, `Path=/`. Halaman: status 403, `Cache-Control: no-store`.
- Penanda `txn.gui_layer`: `challenge` (ditolak), `challengelog` (dicatat).
- Blok: `# haproxy-gui:challenge begin` / `# haproxy-gui:challenge end`.
- Daftar di `/etc/haproxy/maps/`: `challenge_on.lst`, `challenge_log.lst`, `challenge_exempt.lst`. Halaman: `/etc/haproxy/challenge.html`.
- Lihat `view_security`; simpan `manage_config` + CSRF. Teks antarmuka bahasa Indonesia, menu empat bahasa.
- Tidak ada atribut `style` sebaris di template GUI. Berkas CRLF tetap CRLF.
- Tes: `timeout 590 bash .superpowers/sdd/t.sh <paket>`.

## Review Focus

1. `Host` berhuruf besar atau ber-port: tetap dicek (Tugas 1, uji HAProxy).
2. Cookie ditolak browser atau jawaban selalu salah: halaman berhenti memuat ulang dan menjelaskan (Tugas 2).
3. Config disimpan ulang: rahasia tidak berubah, pengunjung yang sudah lolos tidak dicek lagi (Tugas 1).
4. Domain tanpa HTTPS di mode Cek: dialihkan, bukan dibiarkan lolos (Tugas 1).
5. Domain yang tidak ada di map host dikirim lewat formulir: ditolak (Tugas 3).

---

### Task 1: Blok aturan HAProxy

**Files:**
- Create: `internal/haproxycfg/challenge.go`, `internal/haproxycfg/challenge_test.go`
- Modify: `internal/haproxycfg/layers.go` (fence akhir ikut mengosongkan `block`)

**Interfaces:**
- Consumes: `insertFenced`, `stripFenced`, `frontendRange`, `CloudflareCIDRs`, `allowlistFile`, `BlocklistEnd`, `GeoEnd`, `CrawlerEnd`.
- Produces:
  - konstanta `ChallengeBegin`, `ChallengeEnd`, `ChallengeOnFile`, `ChallengeLogFile`, `ChallengeExemptFile`, `ChallengePage`
  - `SetChallengeBlock(content string, frontends []string, on, watch bool, searchUA []string) (string, error)`
  - `ChallengeRules(content string) (on, watch bool)`
  - `ChallengeMissing(content string, frontends []string, on, watch bool) []string`

- [ ] **Step 1: Tulis tes yang gagal** di `challenge_test.go`:
  - `TestSetChallengeBlock`: memasang di frontend HTTP, melewati `mode tcp`, `ChallengeRules` = (true,false) / (false,true) / (true,true), dua kali pasang hasilnya sama.
  - `TestChallengeKeepsSecret`: baris `str(<32 heks>)` sama setelah dipasang ulang; berbeda antara dua config baru.
  - `TestChallengeRemoved`: `on=false, watch=false` mengembalikan isi semula persis, juga untuk CRLF.
  - `TestChallengeAfterDenyBlocks`: blok berada sesudah `CrawlerEnd`, `GeoEnd`, `BlocklistEnd`.
  - `TestChallengeRedirectsHTTP`: ada `redirect scheme https code 302` dengan `!{ ssl_fc }` hanya bila `on`.
  - `TestChallengeMissing`: sama dengan pola `CrawlerMissing`.
- [ ] **Step 2:** Jalankan `t.sh ./internal/haproxycfg/`. Diharapkan FAIL "undefined: SetChallengeBlock".
- [ ] **Step 3: Implementasikan** `challenge.go`. Aturan berikut sudah diuji di 2.8.34 dan 3.4.10:

```
acl gui_ch_cf src <CloudflareCIDRs>
http-request set-var(txn.gui_ch_ip) src if !gui_ch_cf
http-request set-var(txn.gui_ch_ip) req.hdr_ip(CF-Connecting-IP) if gui_ch_cf
http-request set-var(txn.gui_ch_host) req.hdr(host),lower,field(1,:)
http-request set-var(txn.gui_ch_day) date(),div(86400)
http-request set-var(txn.gui_ch_seed) str(<rahasia>),concat(|,txn.gui_ch_ip),concat(|,txn.gui_ch_host),concat(|,txn.gui_ch_day),sha2(256),hex
http-request set-var(txn.gui_ch_n) req.cook(gui_pow)
http-request set-var(txn.gui_ch_proof) var(txn.gui_ch_seed),concat(.,txn.gui_ch_n),sha2(256),hex if { var(txn.gui_ch_n) -m found }
acl gui_ch_ok var(txn.gui_ch_proof) -m beg 0000
acl gui_ch_free path_beg /.well-known/acme-challenge/
acl gui_ch_free path_beg -f <exempt>
acl gui_ch_free var(txn.gui_ch_ip) -m ip -f <allowlistFile>
acl gui_ch_free req.fhdr(user-agent) -i -m sub <searchUA...>
# hanya bila on:
acl gui_ch_on var(txn.gui_ch_host) -m str -i -f <on>
http-request redirect scheme https code 302 if gui_ch_on !gui_ch_free !{ ssl_fc }
http-request set-var(txn.gui_layer) str(challenge) if gui_ch_on !gui_ch_ok !gui_ch_free
http-request return status 403 content-type "text/html; charset=utf-8" hdr Cache-Control no-store lf-file <halaman> if gui_ch_on !gui_ch_ok !gui_ch_free
# hanya bila watch:
acl gui_ch_watch var(txn.gui_ch_host) -m str -i -f <log>
http-request set-var(txn.gui_layer) str(challengelog) if gui_ch_watch !gui_ch_ok !gui_ch_free
```

  Rahasia: ambil dari blok yang ada dengan regexp `str\(([0-9a-f]{32})\),concat`, kalau tidak ada buat dari `crypto/rand`. Sisipkan dengan `insertFenced(..., BlocklistEnd, GeoEnd, CrawlerEnd)`. `ChallengeRules` mengabaikan baris komentar. Pakai ulang logika `CrawlerMissing` lewat helper bersama `missingIn(content, frontends, has func(section string) bool)`.
- [ ] **Step 4:** `t.sh ./internal/haproxycfg/`. Diharapkan PASS.
- [ ] **Step 5: Uji HAProxy nyata** (2.8 dan 3.4, klien di dalam container `golang:1.26-alpine` yang sudah ada, jangan unduh image baru). Config hasil `SetChallengeBlock`. Diharapkan: tanpa cookie 403; jawaban benar 200; salah atau kosong 403; domain lain 200; jalur dikecualikan 200; `Host: A.TEST:8443` tetap 403 tanpa cookie; HTTP di mode Cek 302. Berkas uji ditaruh di `.superpowers/sdd/challenge/`.
- [ ] **Step 6: Commit** `feat: HAProxy rules for a per-domain browser check`.

### Task 2: Halaman cek, berkas, dan data

**Files:**
- Create: `deploy/challenge.html`, `cmd/haproxy-gui/challenge_html_test.go`
- Modify: `deploy/install.sh:34`, `deploy/apply-release.sh:69`, `release.sh:23`, `internal/cfgfile/cfgfile.go:71`, `internal/rollup/rollup.go:243`, `internal/web/attacks.go:31`, `internal/web/summary.go` (`layerNames`, `layerName`, `layerStates`)
- Test: `internal/rollup/rollup_challenge_test.go`, `internal/web/challenge_layer_test.go`

**Interfaces:**
- Consumes: konstanta dan `ChallengeRules` dari Tugas 1.
- Produces: kode lapisan `challenge`; berkas halaman yang dipakai `lf-file`.

- [ ] **Step 1: Tulis tes yang gagal:**
  - `TestChallengeHTML`: setiap `%` di berkas adalah bagian dari `%%` atau `%[var(txn.gui_ch_seed)]`; memuat `<noscript>`, `crypto.subtle`, `SameSite=Lax`, `Secure`, `sessionStorage`; tidak memuat `http://` atau `https://` (tanpa sumber luar).
  - `TestCollectChallengeOutcomes`: baris bertanda `challenge` dihitung `denied`, `challengelog` dihitung `logged`.
  - `TestChallengeLayerState`: `layerStates` = "on" bila Cek, "watch" bila hanya Catat; `layerName("challengelog")` = "Cek browser".
- [ ] **Step 2:** `t.sh ./cmd/haproxy-gui/ ./internal/rollup/ ./internal/web/`. Diharapkan FAIL.
- [ ] **Step 3: Implementasikan.** Halaman: baca benih dari elemen tersembunyi; cari `n` mulai 0; simpan `gui_pow=<n>`; `location.reload()`. Hitungan muat ulang di `sessionStorage`; setelah 2 kali tanpa lolos, berhenti dan tampilkan "Browser menolak cookie atau jam berbeda. Izinkan cookie lalu muat ulang." `apply-release.sh` selalu menyalin `challenge.html` ke `/etc/haproxy/` (root:haproxy 644) dan membuat tiga daftar bila belum ada (root:haproxy 664); `install.sh` sama. `release.sh` menyalin `deploy/*.html`. Tambah `challenge`, `challengelog` ke `attackLayers` (dan `botlog` sudah ada). `layerNames` kode `challenge`; `layerName` memangkas akhiran `log` seperti sekarang.
- [ ] **Step 4:** Jalankan lagi. Diharapkan PASS. Periksa `bash release.sh` memuat `deploy/challenge.html` (`tar tzf`).
- [ ] **Step 5: Commit** `feat: the browser check page and its counts`.

### Task 3: Halaman `/security/challenge`

**Files:**
- Create: `internal/web/challenge.go`, `internal/web/challenge_test.go`, `internal/web/list_install.go`, `cmd/haproxy-gui/templates/challenge.html`, `cmd/haproxy-gui/challenge_page_test.go`
- Modify: `internal/web/crawlers.go` (pakai `installLists`), `cmd/haproxy-gui/routes.go:229`, `internal/web/nav.go:45`, `internal/web/policy.go:394`, `internal/i18n/i18n.go`, `cmd/haproxy-gui/nav_test.go`

**Interfaces:**
- Consumes: `SetChallengeBlock`, `ChallengeRules`, `ChallengeMissing`, `publicFrontends`, `writeList`, `crawler.Known()`, `RollupReader.Counts`.
- Produces:
  - `func (s *PoolService) installLists(r *http.Request, action, summary string, files map[string][]byte, updated, current string) error` (tulis, apply, pulihkan bila gagal; dipindahkan dari `CrawlerPage.install`)
  - `ChallengePage{Service *PoolService; Rollup RollupReader; Templates *template.Template; OnPath, LogPath, ExemptPath, HTTPMap, HTTPSMap string; Now func() time.Time}` dengan `Page` dan `Save`
  - formulir: `domain:<nama>` = `off`|`log`|`check`, `exempt` (textarea), `confirm_check=1`

- [ ] **Step 1: Pindahkan** logika tulis-apply-pulihkan ke `installLists`; `t.sh ./internal/web/` tetap PASS tanpa mengubah tes crawler.
- [ ] **Step 2: Tulis tes yang gagal:**
  - `TestChallengeSaveWritesListsAndRule`
  - `TestChallengeRefusesUnknownDomain`, `TestChallengeRefusesBadPath` (tanpa `/` di depan, mengandung spasi), `TestChallengeCheckNeedsConfirm`
  - `TestChallengeAllOffRemovesRule`
  - `TestChallengeViewCountsAndMissing`: hitungan 24 jam per domain (lapisan `challenge` + `challengelog`), peringatan frontend tanpa aturan
  - `TestChallengePageRenders` di `cmd`: viewer tanpa `manage_config` tidak melihat tombol simpan; tidak ada `style=`
- [ ] **Step 3:** `t.sh ./cmd/haproxy-gui/ ./internal/web/`. Diharapkan FAIL.
- [ ] **Step 4: Implementasikan.** Domain = gabungan unik kolom pertama kedua map, huruf kecil, terurut. Menu `challenge` sesudah `bots`, kunci `nav_challenge`: "Cek browser", "Browser check", "浏览器验证", "ブラウザ確認". Rute `GET /security/challenge`, `POST /api/challenge`. `/security/challenge` masuk daftar tujuan kembali. Halaman menampilkan batasan spec (headless, User-Agent palsu, API harus didaftarkan, kunjungan pertama ikut terhitung).
- [ ] **Step 5:** Jalankan lagi. Diharapkan PASS.
- [ ] **Step 6: Commit** `feat: turn the browser check on per domain`.

### Task 4: Uji ujung ke ujung

- [ ] **Step 1:** HAProxy nyata dengan `deploy/challenge.html` asli dan config dari `SetChallengeBlock`; buka di browser lewat TLS lokal bersertifikat uji. Diharapkan: halaman menyelesaikan hitungan dan memuat ulang ke backend. Bila browser menolak sertifikat uji, jalankan skrip halaman itu dengan `crypto.subtle` di `http://localhost` dan catat batasnya.
- [ ] **Step 2:** Tangkapan halaman `/security/challenge` pada lebar 1280 dan 375.
- [ ] **Step 3:** `t.sh ./...`. Diharapkan semua PASS. Hapus `.superpowers/sdd/challenge/`.
