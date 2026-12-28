# Blokir Negara dan Jaringan Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Admin memilih negara dan ASN yang ditolak atau hanya dicatat oleh HAProxy di frontend publik.

**Architecture:** GUI menyusun daftar CIDR dari database `.mmdb` yang sudah dibaca `internal/geoip`, menulisnya ke satu file ACL, dan memasang blok berpagar di frontend publik lewat jalur apply yang ada. Penanda lapisan Tahap 2 mendapat dua kode baru, `geo` dan `geolog`.

**Tech Stack:** Go (html/template, SQLite), HAProxy 2.8 dan 3.4, maxminddb-golang/v2 v2.8.0, mmdbwriter (tes).

**Spec:** `docs/superpowers/specs/2026-12-28-gui-blokir-geo-design.md`

## Global Constraints

- File ACL: `/etc/haproxy/maps/geo_block.lst`, `root:haproxy`, 664, diganti lewat rename.
- Batas 200.000 rentang. Rentang privat dan loopback tidak pernah masuk.
- Mode: `off` (bawaan), `log`, `deny`. Penolakan `deny_status 403`.
- Hanya frontend `BlocklistFrontends`; GUI :9443 tidak disentuh.
- Sumber Cloudflare dicocokkan lewat `CF-Connecting-IP`; sumber lain lewat `src`.
- Lihat butuh `view_security`; simpan butuh `manage_config` dan CSRF.
- Tidak ada dependensi baru, tidak ada unduhan.
- Tes: `bash .superpowers/sdd/t.sh <paket>` (tidak ada Go di host).

## Review Focus

1. Database negara ada tetapi database ASN tidak, dan admin mengisi ASN: ditolak dengan pesan, bukan daftar kosong. (Task 1)
2. Pilihan menghasilkan nol rentang (kode negara salah ketik): mode `deny` atau `log` ditolak, config tidak berubah. (Task 3)
3. Apply gagal saat menyimpan: file ACL lama dan pengaturan lama kembali. (Task 3)
4. Admin membuka GUI lewat HAProxy (`RemoteAddr` 127.0.0.1): pemeriksaan memakai IP asli dari `X-Forwarded-For`, dan menolak mode `deny` bila IP tidak diketahui. (Task 3)
5. Edit pool atau batas laju setelah blok terpasang: blok geo dan penandanya tetap ada. (Task 2)

---

### Task 1: Daftar rentang dari database

**Files:** Create `internal/geoip/prefixes.go`, `internal/geoip/prefixes_test.go`

**Interfaces — Produces:**
- `func (l *Locator) Prefixes(countries []string, asns []uint, limit int) ([]netip.Prefix, error)` — gabungan, terurut, tanpa duplikat.
- `var ErrTooManyPrefixes`, `var ErrNoDatabase` (database yang diperlukan pilihan itu tidak dimuat).

- [ ] **Step 1: Tes gagal** memakai `writeDB` yang sudah ada: `TestPrefixesByCountryAndASN` (ID → rentang ID saja; ASN 64500 → rentangnya; IPv4 dan IPv6; kode huruf kecil diterima), `TestPrefixesSkipsPrivate` (10.0.0.0/8 bertanda ID tidak keluar), `TestPrefixesLimit` (3 rentang, limit 2 → `ErrTooManyPrefixes`), `TestPrefixesNeedsDatabase` (ASN diminta tanpa database ASN → `ErrNoDatabase`; `Locator` nil → `ErrNoDatabase`).
- [ ] **Step 2:** `t.sh ./internal/geoip/` — Expected: FAIL `undefined: Prefixes`.
- [ ] **Step 3: Implementasi** dengan `Reader.Networks()` dan `Result.Prefix()` (periksa tanda tangan di module cache v2.8.0).
- [ ] **Step 4:** `t.sh ./internal/geoip/` — Expected: `ok`.
- [ ] **Step 5: Commit** `feat: list the address ranges of countries and networks`

### Task 2: Blok HAProxy dan penanda lapisan

**Files:** Create `internal/haproxycfg/geo.go`, `geo_test.go`; Modify `layers.go`

**Interfaces — Produces:**
- `const GeoFile = "/etc/haproxy/maps/geo_block.lst"`, `GeoBegin = "# haproxy-gui:geo begin"`, `GeoEnd = "# haproxy-gui:geo end"`.
- `func SetGeoBlock(content string, frontends []string, mode string) (string, error)` — `off` mencabut; `log` dan `deny` mengganti blok yang ada.
- `func GeoMode(content string) string` — `off`, `log` atau `deny`.

Isi blok (mode `deny`):

```
acl gui_geo_cf src <CloudflareCIDRs>
http-request deny deny_status 403 if !gui_geo_cf { src -f <GeoFile> } !{ src -f <allowlist> }
http-request deny deny_status 403 if gui_geo_cf { req.hdr_ip(CF-Connecting-IP) -f <GeoFile> } !{ req.hdr_ip(CF-Connecting-IP) -f <allowlist> }
```

Mode `log`: dua baris terakhir menjadi `http-request set-var(txn.gui_layer) str(geolog) if <kondisi sama>`. Letak: sesudah `BlocklistEnd`; bila tidak ada, sebelum `use_backend`/`default_backend` pertama. Frontend `mode tcp` dilewati, frontend yang tidak ada → error, CRLF dipertahankan.

- [ ] **Step 1: Tes gagal:** `TestSetGeoBlockDeny`, `TestSetGeoBlockLog`, `TestSetGeoBlockOffRestores` (teks sama persis, juga CRLF), `TestSetGeoBlockTwice` (idempoten, ganti mode), `TestGeoBlockAfterBlocklist`, `TestLayerMarksGeo` (`str(geo)` sebelum tiap deny; setelah `SetRateLimit` lalu `EnsureLayerMarks` blok geo dan penanda tetap ada).
- [ ] **Step 2:** `t.sh ./internal/haproxycfg/` — Expected: FAIL.
- [ ] **Step 3: Implementasi;** di `layers.go` tambah `case GeoBegin: block = "geo"` dan `layerOf` mengembalikan `geo`.
- [ ] **Step 4:** `t.sh ./internal/haproxycfg/` — Expected: `ok`.
- [ ] **Step 5: Commit** `feat: refuse or note listed ranges in public frontends`

### Task 3: Halaman dan penyimpanan

**Files:** Create `internal/web/geoblock.go`, `geoblock_test.go`, `cmd/haproxy-gui/templates/geo.html`; Modify `routes.go`, `nav.go`, `i18n.go` (`nav_geo` = "Blokir negara & jaringan"), `cfgfile.go` (`StandardMapFiles`), `policy.go` (`policyReturnTarget` menerima `/security/geo`)

**Interfaces — Consumes:** Task 1 `Prefixes`, Task 2 `SetGeoBlock`, `GeoMode`; `PoolService.applyConfig`; `Store.GetSetting/SetSetting`.
**Produces:**
- `type GeoBlockSetting struct{Mode string; Countries []string; ASNs []uint; Ranges int; BuiltAt time.Time; Error string}`, kunci setting `geo_block`.
- `type GeoLists interface{ Loaded() bool; Prefixes([]string, []uint, int) ([]netip.Prefix, error); Lookup(string) geoip.Info }`
- `type GeoBlock struct{Service *PoolService; Settings; Lists GeoLists; Templates; ListPath, AllowPath string; Now func() time.Time}` dengan `Page` (`GET /security/geo`) dan `Save` (`POST /api/geo`).
- `func adminIP(r *http.Request) (netip.Addr, bool)` — `RemoteAddr`; bila loopback, entri terakhir `X-Forwarded-For`.

Batas: 200.000. ASN ditulis `AS64500` atau `64500`, satu per baris. Negara: `<select multiple>` kode ISO dari daftar nama di Go (`isoCountries`, semua 249).

- [ ] **Step 1: Tes gagal:** simpan `deny` menulis file dan blok; `off` mencabut blok; kode negara tak dikenal, ASN bukan angka, mode tak dikenal → pesan "Gagal", tidak ada yang berubah; nol rentang → ditolak; lebih dari batas → ditolak, file lama utuh; GeoIP belum dimuat → form nonaktif dengan teks `KONSOLGW_GEOIP=dbip`; apply gagal → file dan setting lama kembali; IP admin dalam daftar (langsung dan lewat `X-Forwarded-For`) → ditolak dengan IP disebut; IP admin di allowlist → diterima; loopback tanpa header pada `deny` → ditolak; audit memuat mode, negara, ASN, jumlah; route: `view_security` untuk `GET`, `manage_config` + CSRF untuk `POST` (periksa baris di `routes.go`, seperti `attacks_templates_test.go`).
- [ ] **Step 2:** `t.sh ./internal/web/ ./cmd/haproxy-gui/` — Expected: FAIL.
- [ ] **Step 3: Implementasi.** Urutan simpan: validasi → susun rentang → periksa IP admin → tulis file (temp + rename, 0664) → apply config → simpan setting. Gagal apply → kembalikan file lama. Seluruhnya di bawah `Service.mu`.
- [ ] **Step 4:** `t.sh ./internal/web/ ./cmd/haproxy-gui/` — Expected: `ok`.
- [ ] **Step 5: Commit** `feat: choose blocked countries and networks in the GUI`

### Task 4: Susun ulang setelah database berubah

**Files:** Modify `internal/web/geoblock.go`, `geoblock_test.go`, `cmd/haproxy-gui/main.go`

**Interfaces — Produces:** `func (g *GeoBlock) Rebuild() error`; goroutine tiap 1 jam di `main.go`.

- [ ] **Step 1: Tes gagal:** `TestRebuildAppliesOnlyWhenChanged` (database sama → tidak apply; rentang berubah → file baru dan apply sekali), `TestRebuildKeepsFileOnError` (database gagal dibaca atau hasil nol → file lama, `Setting.Error` terisi dan tampil di halaman), mode `off` → tidak melakukan apa pun.
- [ ] **Step 2:** `t.sh ./internal/web/` — Expected: FAIL.
- [ ] **Step 3: Implementasi.** Apply memakai request buatan dengan `auth.WithUser` berpengguna `system`.
- [ ] **Step 4:** `t.sh ./internal/web/ ./cmd/haproxy-gui/` — Expected: `ok`.
- [ ] **Step 5: Commit** `feat: rebuild the blocked ranges when the database changes`

### Task 5: Lapisan "Negara dan jaringan" di Ringkasan dan Serangan

**Files:** Modify `internal/web/summary.go`, `attacks.go`, `internal/rollup/rollup.go`, `templates/summary.html`, `attacks.html`, dan tesnya

**Interfaces — Consumes:** kode `geo`, `geolog`; `GeoMode`.

- [ ] **Step 1: Tes gagal:** rollup menghitung `gui=geo/` sebagai `denied` dan `gui=geolog/` sebagai `logged`; kartu "Negara dan jaringan" bertautan `?layer=geo`, `on` pada mode `deny`, `watch` pada `log`, "Belum aktif" pada `off`; petunjuk "Temuan ada di halaman WAF" hanya untuk kartu WAF; filter `layer=geo` dan `geolog` diterima; `layerName("geolog")` = "Negara dan jaringan".
- [ ] **Step 2:** `t.sh ./internal/rollup/ ./internal/web/ ./cmd/haproxy-gui/` — Expected: FAIL.
- [ ] **Step 3: Implementasi.** Kode lapisan berakhiran `log` diperlakukan sama di `layerName` dan rollup. Halaman `/security/geo` memberi tahu bila pencatatan lapisan mati.
- [ ] **Step 4:** Expected: `ok`.
- [ ] **Step 5: Commit** `feat: count refusals by country and network`

### Task 6: Pemasangan dan pemeriksaan akhir

**Files:** Modify `deploy/install.sh`, `deploy/apply-release.sh`

- [ ] **Step 1:** Kedua script membuat `geo_block.lst` (`root:haproxy`, 664) bila belum ada; `bash -n` keduanya.
- [ ] **Step 2:** `t.sh ./...` — Expected: semua `ok`.
- [ ] **Step 3:** `haproxy -c` pada `tuning/haproxy.cfg` dengan blok geo `deny`, `log`, dan penanda, di `haproxy:2.8` dan `haproxy:3.4` — Expected: valid.
- [ ] **Step 4:** Uji jalan di container (kedua versi): IP dalam daftar 403; di allowlist 200; mode `log` 200 dengan `gui=geolog`; `CF-Connecting-IP` palsu dari sumber biasa diabaikan.
- [ ] **Step 5:** Ukur `Prefixes` untuk CN+US+RU pada database uji berisi 200.000 rentang; catat waktunya. Expected: di bawah 5 detik.
- [ ] **Step 6:** Lihat `/security/geo` di browser pada 1280 px dan 375 px, gelap dan terang — Expected: tidak ada geser samping.
- [ ] **Step 7: Commit** `chore: create the geo block list on install`, lalu `bash release.sh`. Pengguna memasang di server 2 dan memastikan `KONSOLGW_GEOIP` aktif; mulai dari mode "Hanya catat".
