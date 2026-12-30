# Cache File Statis Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cache file statis HAProxy, diatur per pool, dengan halaman pengaturan dan daftar file.

**Architecture:** Pengaturan hidup di `haproxy.cfg` sendiri (komentar penanda menyimpan nilainya, seperti batas laju), tanpa tabel basis data. Blok backend ditulis di akhir backend; perubahan diterapkan lewat `PoolService.applyConfig`. Statistik dibaca dari log HAProxy dan `show cache`.

**Tech Stack:** Go, `html/template`, htmx, HAProxy 2.8 dan 3.4.

**Spec:** `docs/superpowers/specs/2026-12-30-gui-cache-statis-design.md`

## Global Constraints

- Ukuran per pool bawaan 16 MB; total semua pool paling banyak 512 MB.
- Objek maksimal bawaan 512 KB, tidak lebih dari setengah ukuran pool.
- Umur maksimal bawaan 3600 detik, rentang 60–86400.
- Ekstensi hanya dari `haproxycfg.StaticExtensions`. Video dan audio tidak tercentang.
- Hanya pool mode HTTP. Mati secara bawaan.
- Kompresi: `gzip` untuk `text/css text/javascript application/javascript image/svg+xml`. HTML tidak.
- Blok bertanda `# haproxy-gui:cache begin` / `# haproxy-gui:cache end`.
- Tidak ada sumber eksternal dan tidak ada atribut `style` baru (`cmd/haproxy-gui/inline_style_test.go`).
- Semua teks halaman lewat `internal/i18n/i18n.go`, Indonesia dan Inggris.
- Tes: `timeout 590 bash .superpowers/sdd/t.sh ./... > /tmp/s.txt 2>&1`, lalu cari `FAIL|^--- |vet:|^gofmt|^STOP`. Skrip selalu keluar 0.
- Jangan commit `.claude/`, `.superpowers/`, `bash.exe.stackdump`, `haproxy-migrasi/`.

## Review Focus

1. Anggota ditambahkan ke pool tanpa anggota saat cache aktif: baris `server` harus di luar blok, dan mematikan cache tidak boleh menghapusnya (Tugas 2).
2. Batas laju dipasang setelah cache: aturannya tetap di atas blok cache, dan menghapus salah satu tidak merusak yang lain (Tugas 2).
3. Konfigurasi berakhiran CRLF: blok ikut CRLF dan hapus mengembalikan teks asli (Tugas 2).
4. Header `Host` berbahaya di log: ditampilkan sebagai teks, tanpa tautan (Tugas 6).
5. Mengubah ukuran sebuah pool: total 512 MB dihitung tanpa ukuran lama pool itu (Tugas 2).

## Pilihan yang melengkapi spec

- Persentase hit = hit / semua permintaan `GET` berekstensi terpilih di pool itu. Log tidak menunjukkan cookie, jadi permintaan bercookie ikut dihitung. Halaman menyebutnya.
- Halaman daftar file butuh `CapViewLogs`, karena isinya berasal dari log.
- "Kosongkan cache" menerapkan ulang konfigurasi aktif lewat `applyConfig`, tanpa helper baru.

---

### Task 1: Buktikan konfigurasi di HAProxy asli

**Files:** Create: `.superpowers/cache-probe/haproxy.cfg` (tidak di-commit)

**Interfaces:** Produces: nilai field server pada log saat hit (diharapkan `<CACHE>`), dipakai Tugas 3.

- [ ] **Step 1:** Minta izin mengunduh image Docker `haproxy:2.8` dan `haproxy:3.4`.
- [ ] **Step 2:** Tulis konfigurasi: blok persis seperti bagian "Konfigurasi" spec, ditambah kompresi, `option httplog`, dan backend uji yang menjawab file statis.
- [ ] **Step 3:** Jalankan `haproxy -c -f` di kedua versi. Expected: `Configuration file is valid`, tanpa peringatan tentang urutan filter.
- [ ] **Step 4:** Jalankan, minta `/a.css` dua kali. Expected: baris log kedua memuat `<backend>/<CACHE>`, dan backend uji hanya menerima satu permintaan.
- [ ] **Step 5:** Ulangi dengan header `Cookie: x=1`, lalu dengan respons `Set-Cookie`. Expected: keduanya selalu sampai ke backend uji.
- [ ] **Step 6:** Jalankan `show cache` di soket. Simpan keluarannya sebagai bahan tes Tugas 4.

Bila sebuah Expected meleset, berhenti dan perbaiki spec sebelum Tugas 2.

### Task 2: Membaca dan menulis blok cache

**Files:**
- Create: `internal/haproxycfg/cache.go`, `internal/haproxycfg/cache_test.go`
- Modify: `internal/haproxycfg/parse.go` (baris di dalam blok cache tidak menggeser `lastBodyLine`)

**Interfaces:**
- Produces:
  - `type CacheSpec struct { Cache, Gzip, Shared bool; SizeMB, ObjectKB, MaxAgeSec int; Extensions, Domains []string }`
  - `func DefaultCacheSpec() CacheSpec` (16, 512, 3600; ekstensi bawaan; `Cache` dan `Gzip` false)
  - `func SetCache(content, pool string, spec CacheSpec) (string, error)`; `Cache` dan `Gzip` keduanya false menghapus
  - `func CacheOf(content, pool string) (CacheSpec, bool)`

Komentar penanda di backend menyimpan seluruh spec:
`# haproxy-gui:cache begin cache=true gzip=false shared=false size=16 object=512 age=3600 ext=.css,.js domains=a.id,b.id`

- [ ] **Step 1: Tulis tes yang gagal.** Nama dan pernyataan:
  - `TestSetCache_WritesSectionAndBackendBlock`: ada `cache gui_https_oms`, `total-max-size 16`, `max-object-size 524288`, `process-vary on`; blok backend sesudah baris `server` terakhir; `cache-use` sebelum `cache-store`.
  - `TestSetCache_DomainsAndShared`: tanpa domain tidak ada `gc_host`; dua domain menghasilkan `-m str a.id b.id`; `Shared` menghilangkan `!gc_cookie`; `!gc_auth` selalu ada.
  - `TestSetCache_GzipOnly`: hanya `filter compression` dan dua baris `compression`; tidak ada bagian `cache`.
  - `TestSetCache_RoundTrip`: terapkan dua kali sama dengan sekali; `CacheOf` mengembalikan spec yang sama; mematikan mengembalikan teks asal, termasuk versi CRLF.
  - `TestSetCache_OnlyThatPool`: pool lain tidak berubah byte pun.
  - `TestSetCache_Rejects`: pool tidak ada, pool `mode tcp` (langsung atau dari `defaults`), domain tidak sah, ekstensi di luar daftar, cache tanpa ekstensi, ukuran 0 atau 513, total dua pool 513 (tetapi mengubah 256 menjadi 512 pada satu-satunya pool diterima), objek lebih dari setengah ukuran, umur 59 atau 86401.
  - `TestSetCache_MemberAddedToEmptyPool`: `AddMember` menulis `server` di luar blok; mematikan cache menyisakannya.
  - `TestSetCache_WithRateLimit`: `SetRateLimit` sesudah `SetCache` berada di atas blok; `RemoveRateLimit` dan mematikan cache tidak saling merusak.
- [ ] **Step 2:** Jalankan tes. Expected: gagal karena `SetCache` belum ada.
- [ ] **Step 3:** Implementasikan. Domain dikecilkan hurufnya dan divalidasi dengan `ValidDomain`. Bagian `cache` ditaruh di akhir berkas. Pakai `poolBodyRange` untuk batas backend.
- [ ] **Step 4:** Jalankan tes. Expected: semua `ok`.
- [ ] **Step 5:** Commit `feat: write the static cache block per pool`.

### Task 3: Statistik dari log

**Files:**
- Modify: `internal/haproxylog/reader.go` (`Line.Bytes int64`; tangkap angka byte di `httplogRE`, geser indeks grup sesudahnya)
- Create: `internal/cachelog/cachelog.go`, `internal/cachelog/cachelog_test.go`

**Interfaces:**
- Produces:
  - `type File struct { Host, Path, Ext string; Size int64; Hits int; Bytes int64; Last time.Time }`
  - `type Pool struct { Requests, Hits int; HitBytes int64; Files []File; Truncated bool }`
  - `func Summarize(ctx context.Context, logPath string, since time.Time, exts map[string][]string) (map[string]Pool, error)`; kunci `exts` adalah nama pool

`Size` adalah byte respons hit terakhir, termasuk header. Paling banyak 10.000 file per pool; kelebihannya menyalakan `Truncated`. Baca lewat `haproxylog.Archive` dan `ScanArchive`.

- [ ] **Step 1: Tes yang gagal.** `TestParseLine_Bytes` (baris contoh di komentar `httplogRE` memberi `Bytes == 1045`, `Server` `<CACHE>` terbaca, `Host` tetap benar). `TestSummarize`: dua hit dan satu miss atas `/a.css` memberi `Requests 3, Hits 2`; `?token=x` tidak muncul di `Path`; `POST`, ekstensi lain, pool lain, dan baris sebelum `since` diabaikan; dua host dengan path sama menjadi dua `File`.
- [ ] **Step 2:** Jalankan. Expected: gagal kompilasi pada `Bytes`.
- [ ] **Step 3:** Implementasikan.
- [ ] **Step 4:** Jalankan seluruh tes. Expected: tes lama `haproxylog` tetap `ok`.
- [ ] **Step 5:** Commit `feat: count cache hits from the HAProxy log`.

### Task 4: `show cache`

**Files:** Modify: `internal/runtime/client.go`, `internal/runtime/client_test.go`

**Interfaces:** Produces: `type CacheUse struct { Objects, FreeBlocks int }`, `func (c *Client) ShowCache() (map[string]CacheUse, error)`; kunci nama cache.

- [ ] **Step 1:** Tes yang gagal `TestShowCache` dengan keluaran dari Tugas 1: dua cache, jumlah objek dan `available blocks` terbaca.
- [ ] **Step 2:** Jalankan. Expected: gagal. **Step 3:** Implementasikan. **Step 4:** Expected `ok`.
- [ ] **Step 5:** Commit `feat: read show cache from the runtime socket`.

### Task 5: Halaman Cache

**Files:**
- Create: `internal/web/cache_page.go`, `internal/web/cache_page_test.go`, `cmd/haproxy-gui/templates/cache.html`
- Modify: `cmd/haproxy-gui/routes.go`, `internal/web/nav.go`, `internal/i18n/i18n.go`, `cmd/haproxy-gui/static/app.css`, `cmd/haproxy-gui/templates_test.go`

**Interfaces:**
- Consumes: Tugas 2, 3, 4.
- Produces: `type CachePage struct { Service *PoolService; Templates *template.Template; LogPath string; Show func() (map[string]runtime.CacheUse, error) }` dengan `Page`, `Preview`, `Save`, `Flush`.

Rute: `GET /cache` (`requireAuth`); `POST /api/cache/{pool}/preview`, `POST /api/cache/{pool}`, `POST /api/cache/flush` (`requireAuth`, `requireManageConfig`, `auth.RequireCSRF`). Menu "Cache" di grup Situs, sesudah Pool. Penulisan memegang `Service.mu` dan lewat `applyConfig` (aksi audit `cache.set`, `cache.flush`). Statistik disimpan 60 detik.

Tata letak (hasil supervisi desain; pakai komponen yang sudah ada):

- Atas: `.stat-row` berisi pool aktif, memori dipesan / 512 MB, hit 24 jam, byte dihemat.
- Satu baris per pool: nama, domain, status berupa teks (`Cache aktif`, `Hanya gzip`, `Mati`), persentase hit, byte dihemat, jumlah objek, memori terpakai, tombol **Lihat file**. Status tidak boleh hanya warna.
- Formulir ada di `<details>` "Atur" per baris, supaya daftar tetap ringkas. Ekstensi dalam `fieldset` berlegenda per kelompok.
- Pratinjau dulu, lalu Terapkan, seperti batas laju.
- Peringatan "File statis sama untuk semua orang" menempel pada kotaknya: `Jangan aktifkan bila situs menyajikan file pribadi berdasarkan login cookie.`
- Bantuan kompresi: `Berlaku untuk semua domain di pool ini.`
- **Kosongkan cache** terpisah dari formulir, dengan `hx-confirm`: `Semua cache di server ini dikosongkan dan HAProxy di-reload. Lanjutkan?`
- Keadaan kosong: tanpa pool HTTP; cache aktif tetapi belum ada hit (`Belum ada hit dalam 24 jam terakhir.`); log atau soket tidak terbaca (tampilkan `—` dan alasannya, halaman tetap terbuka).
- Peran tanpa hak ubah melihat angka tanpa formulir.

- [ ] **Step 1: Tes yang gagal.** `TestCacheSave_AppliesAndAudits`, `TestCacheSave_InvalidKeepsConfig` (pesan Indonesia, `Apply` tidak dipanggil), `TestCacheFlush_AppliesActiveConfig`, `TestCachePage_SocketErrorStillRenders`; di `templates_test.go` kasus `/cache` memuat `Kosongkan cache` dan nama pool.
- [ ] **Step 2:** Jalankan. Expected: gagal. **Step 3:** Implementasikan.
- [ ] **Step 4:** Jalankan seluruh tes. Expected: semua `ok`, termasuk penjaga inline style.
- [ ] **Step 5:** Commit `feat: add the cache page`.

### Task 6: Lihat file di cache

**Files:**
- Create: `internal/web/cache_files.go`, `internal/web/cache_files_test.go`, `cmd/haproxy-gui/templates/cache_files.html`
- Modify: `cmd/haproxy-gui/routes.go`, `internal/i18n/i18n.go`, `cmd/haproxy-gui/templates_test.go`

**Interfaces:** Consumes: `cachelog.File`. Produces: `func filterCacheFiles(files []cachelog.File, q, host, ext, sortBy string, page int) (rows []cachelog.File, pages int)`.

Rute: `GET /cache/{pool}/files` (`requireAuth`, `auth.RequireCapability` untuk `CapViewLogs`). 50 baris per halaman; urut `hits` (bawaan), `size`, `last`. Saringan lewat `GET` biasa supaya bisa dibagikan.

Catatan di atas tabel: `File yang sudah disajikan dari cache dalam 24 jam terakhir, bukan isi memori saat ini.` Tabel di dalam `.table-scroll`; path panjang dipenggal. Keadaan kosong membedakan "belum ada hit" dari "saringan tidak cocok". Tautan **Buka** hanya bila host lolos `ValidDomain`: `https://` + host + path ter-escape, `target="_blank" rel="noopener noreferrer"`.

- [ ] **Step 1: Tes yang gagal.** `TestFilterCacheFiles` (cari, saring, tiga urutan, halaman di luar rentang dijepit); `TestCacheFiles_HostileHostHasNoLink` (host `evil.com"><script>` tidak menghasilkan `<a` maupun `<script`); peran tanpa `CapViewLogs` mendapat 403; `templates_test.go` memuat path contoh.
- [ ] **Step 2:** Jalankan. Expected: gagal. **Step 3:** Implementasikan. **Step 4:** Expected semua `ok`.
- [ ] **Step 5:** Commit `feat: browse the files served from cache`.

### Task 7: Periksa tampilan dan uji di server 2

- [ ] **Step 1:** Render dengan `PREVIEW_DIR`, buka di lebar 1440, 768, dan 375. Periksa: tidak ada gulir mendatar halaman, fokus keyboard terlihat, `<details>` bisa dipakai tanpa mouse, peringatan cookie terbaca.
- [ ] **Step 2:** `./release.sh`, beri pengguna perintah `scp` dan `apply-release.sh` untuk server 2.
- [ ] **Step 3:** Pengguna mengaktifkan cache pada satu pool. Jalankan daftar "Pengujian" spec satu per satu dan catat hasilnya. Jangan memblokir IP pengguna sendiri.
- [ ] **Step 4:** Kompresi diaktifkan terpisah; catat beban CPU sebelum dan sesudah.
- [ ] **Step 5:** Server 1 hanya sesudah semua lulus dan pengguna menyetujui.
