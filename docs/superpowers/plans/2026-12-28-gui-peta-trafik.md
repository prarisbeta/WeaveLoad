# Peta Asal Permintaan Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Halaman Trafik menampilkan asal permintaan per negara sebagai peta 2D, globe, tabel, dan daftar langsung.

**Architecture:** Bentuk negara disimpan sebagai `static/world.json` (kode, benua, poligon lon/lat), dibuat sekali dari Natural Earth. Server membaca rekap `country`, merender peta 2D sebagai SVG dan tabelnya; `static/map.js` hanya menggambar globe di canvas dari file yang sama dan angka yang sudah ada di tabel.

**Tech Stack:** Go (html/template, SQLite), JavaScript tanpa pustaka, SVG, canvas 2D.

**Spec:** `docs/superpowers/specs/2026-12-28-gui-peta-trafik-design.md`

## Global Constraints

- CSP tetap: tanpa CDN, tanpa dependensi baru, tanpa atribut `style`.
- `static/world.json` paling besar 300 KB; file sumber Natural Earth tidak masuk repo.
- Saringan `map`: kosong (Semua), `denied`, `logged`.
- Skala warna lima tingkat, logaritmik; negara tanpa permintaan netral.
- Daftar langsung 15 baris, tiap 5 detik, hanya `view_security`.
- Unduhan hanya satu: `ne_50m_admin_0_countries.geojson` dari `nvkelso/natural-earth-vector` (sudah diizinkan pengguna).
- Tes: `bash .superpowers/sdd/t.sh <paket>` (tidak ada Go di host).

## Review Focus

1. Kode negara di rekap yang tidak punya bentuk (atau kosong): tetap terhitung di tabel atau "tanpa lokasi", halaman tidak gagal. (Task 2)
2. Satu negara mendominasi (ID 100.000, SG 3): negara kecil tetap berwarna, bukan netral. (Task 2)
3. Nilai `map` atau `range` sembarangan di URL: kembali ke bawaan, tanpa galat. (Task 2)
4. Poligon yang melintasi garis bujur 180 (Rusia, Fiji): tidak menggambar garis melintang di peta 2D maupun globe. (Task 1)
5. Peran tanpa `view_security` memanggil URL daftar langsung: 403. (Task 3)

---

### Task 1: File bentuk negara

**Files:** Create `tools/worldmap/main.go`, `tools/worldmap/main_test.go`, `cmd/haproxy-gui/static/world.json`, `internal/web/world.go`, `world_test.go`

**Interfaces — Produces:**
- `world.json`: `[{"c":"ID","k":"Asia","p":[[lon,lat,lon,lat,...], ...]}]`, derajat dengan satu desimal.
- `tools/worldmap`: `func convert(geojson []byte, tolerance float64) ([]byte, error)`; `go run ./tools/worldmap <sumber> <tujuan>`.
- `internal/web`: `type worldShape struct{ Code, Continent, Path string }`, `func loadWorld(raw []byte) ([]worldShape, error)` (Path = atribut `d` SVG pada `viewBox="0 0 360 180"`, x = lon+180, y = 90-lat).

- [ ] **Step 1:** Unduh sumber ke folder kosong di scratchpad (bukan ke repo); catat ukurannya.
- [ ] **Step 2: Tes gagal** dengan GeoJSON kecil buatan: `TestConvert` (kode dari `ISO_A2_EH`, `-99` dilewati, benua dari `CONTINENT`, `Polygon` dan `MultiPolygon`), `TestConvertSimplifies` (titik segaris hilang, cincin di bawah 3 titik dibuang tetapi negara selalu menyisakan cincin terbesarnya), `TestConvertDateline` (cincin yang melompat lebih dari 180 derajat dipecah menjadi dua cincin), `TestLoadWorldPath`.
- [ ] **Step 3:** `t.sh ./tools/worldmap/ ./internal/web/` — Expected: FAIL.
- [ ] **Step 4: Implementasi;** penyederhanaan Douglas-Peucker.
- [ ] **Step 5:** Jalankan konverter; atur `tolerance` sampai hasil di bawah 300 KB. Tes `TestWorldFile`: ukuran <= 307200, `ID` `SG` `US` `RU` ada, tiap kode ada di `isoCountries`.
- [ ] **Step 6:** `t.sh ./tools/worldmap/ ./internal/web/ ./cmd/haproxy-gui/` — Expected: `ok`.
- [ ] **Step 7: Commit** `feat: country shapes for the traffic map`

### Task 2: Panel peta 2D, tabel, dan benua

**Files:** Create `internal/web/trafficmap.go`, `trafficmap_test.go`, `cmd/haproxy-gui/templates/traffic_map.html`; Modify `internal/web/traffic.go`, `templates/traffic.html`, `static/app.css`, `cmd/haproxy-gui/routes.go`

**Interfaces — Consumes:** Task 1 `loadWorld`, `isoCountries`, `SummaryBuilder.Rollup` jenis `RollupReader`.
**Produces:**
- `type TrafficMap struct{ Rollup RollupReader; Config ConfigStore; GeoOn bool; World []worldShape; Now func() time.Time }`
- `func (m *TrafficMap) build(s Scope, filter string) mapView`
- `mapView{Filter string; Shapes []struct{Code,Name,Path string; N, Level int}; Rows []struct{Code,Name string; N int; Pct float64}; Continents []summaryRow; Unlocated int; GeoOff, Empty, Failed, MarksOff bool}`
- `func heatLevel(n, max int) int` — 0 bila n=0; 1..5 logaritmik.
- `TrafficHandler.Map *TrafficMap` (nil → panel tidak tampil).
- `/traffic` menerima `range=7d`.

Aturan hitung: `Top("country", q, 1000)` dengan `q.Outcome` = filter; "tanpa lokasi" = jumlah `Counts(q)` dikurangi jumlah negara (tidak pernah negatif). Rentang 1 jam memakai jam berjalan dan sebelumnya.

- [ ] **Step 1: Tes gagal:** `TestHeatLevel` (0→0, 1 dari 100000→1, 3 dari 100000→≥1, max→5), `TestMapCountsAndContinents`, `TestMapFilterDenied`, `TestMapUnknownCodeStaysInTable` (kode `XX` dan kosong), `TestMapBadFilter` (`?map=zzz` → Semua), `TestMapStates` (GeoOff, Empty, Failed, MarksOff), template: tanpa `style=`, nama di-escape, teks atribusi DB-IP, `<title>` pada tiap path berwarna, tautan tiga saringan yang mempertahankan domain dan rentang, keterangan bahwa rentang 1 jam mencakup jam berjalan dan sebelumnya, catatan bila rekap tidak punya data untuk rentang itu.
- [ ] **Step 2:** `t.sh ./internal/web/ ./cmd/haproxy-gui/` — Expected: FAIL.
- [ ] **Step 3: Implementasi.** Warna lewat kelas `.heat-0` sampai `.heat-5` dari token yang ada; legenda angka per tingkat. `traffic_map.html` masuk `inlineStyleBaseline` dengan 0.
- [ ] **Step 4:** Expected: `ok`.
- [ ] **Step 5: Commit** `feat: show where requests come from on the traffic page`

### Task 3: Daftar langsung

**Files:** Modify `internal/web/trafficmap.go`, `templates/traffic_map.html`, `routes.go` dan tesnya

**Interfaces — Consumes:** `SummaryBuilder.live(site, "")`, templat `summary_live`, rute `GET /api/summary/live?site=` (sudah dijaga `requireViewSecurity`).
**Produces:** `mapView.CanSecurity bool`, `LiveURL string`, `Events []liveEvent`.

- [ ] **Step 1: Tes gagal:** `TestMapLiveNeedsViewSecurity` (viewer: tanpa IP, tanpa `hx-get`), `TestMapLiveShowsEvents`, baris rute `/api/summary/live` tetap memakai `requireViewSecurity`.
- [ ] **Step 2–4:** merah, pakai ulang templat dan rute yang ada (tanpa rute baru), hijau.
- [ ] **Step 5: Commit** `feat: live refusals under the traffic map`

### Task 4: Globe

**Files:** Create `cmd/haproxy-gui/static/map.js`; Modify `templates/traffic_map.html`, `static/app.css`

**Interfaces — Consumes:** `#origin-map[data-world="/static/world.json"]`; tiap path SVG `data-code` dan kelas `heat-N`; `canvas#origin-globe`; tombol `[data-map-view="flat|globe"]`.

- [ ] **Step 1: Tes gagal** (templat): canvas `tabindex="0"` dengan `aria-label`, dua tombol tampilan, `<script src="/static/map.js" defer>`, tanpa skrip inline.
- [ ] **Step 2:** merah.
- [ ] **Step 3: Implementasi** `map.js` (< 150 baris): proyeksi ortografis, hanya cincin yang titiknya di belahan depan (titik belakang dijepit ke tepi), warna dibaca dari gaya terhitung path SVG sehingga mengikuti tema; seret dan tombol panah memutar 5 derajat; pilihan tampilan di `localStorage` kunci `guiMapView`; tanpa putaran otomatis (memenuhi `prefers-reduced-motion`).
- [ ] **Step 4:** hijau; `node --check` bila tersedia.
- [ ] **Step 5:** Browser dengan halaman yang dirender ke file (CSS, JS, dan world.json disisipkan): 1280 px dan 375 px, terang dan gelap; `scrollWidth == innerWidth`; panah memutar globe; konsol tanpa galat.
- [ ] **Step 6: Commit** `feat: a globe view of the traffic map`, lalu `t.sh ./...` dan `bash release.sh`.
