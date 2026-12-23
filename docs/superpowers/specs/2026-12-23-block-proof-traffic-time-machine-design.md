# Uji blokir dan mesin waktu trafik (desain)

Tanggal: 2026-12-23 · Status: disetujui

## 1. Latar dan tujuan

Dua pertanyaan operator belum bisa dijawab aplikasi:

1. **Apakah IP yang diblokir benar-benar terblokir?** `internal/blocked/blocked.go` mengisi
   `Enforced: true` untuk setiap baris blocklist tanpa bertanya ke HAProxy. Selama aturan
   deny belum terpasang di sebuah frontend, halaman itu tetap menulis "ditolak".
2. **Siapa yang kena kalau aturan ini dipasang?** Rate limit dan blokir baru hanya bisa
   dinilai setelah aktif di produksi. `GET /api/policy/replay` sudah memutar ulang satu hari
   log, tetapi hanya untuk detektor ancaman.

Fitur dibagi dua bagian yang bisa dirilis terpisah. Bagian A dirilis dulu.

### Kriteria berhasil

1. IP di blocklist mendapat status Terbukti hanya setelah HAProxy yang sedang berjalan
   menjawab 403 untuk IP itu di setiap frontend publik.
2. Blocklist yang aturannya tidak dibaca sebuah frontend menghasilkan status Bocor atau Belum
   dipasang, bukan "ditolak".
3. Operator bisa memilih pool, batas, dan rentang waktu, lalu melihat jumlah request dan
   daftar IP yang akan ditolak, tanpa perubahan apa pun di HAProxy.
4. Hasil simulasi menyebut bagian trafik yang tidak bisa dinilai dan seberapa cocok simulasi
   dengan 429 yang benar-benar terjadi.

### Di luar cakupan

- Simulasi aturan WAF: log tidak menyimpan header lengkap atau isi request.
- Menguji firewall (`haproxy-gui-fwsync`, hanya di server 1). Lihat 2.6.
- Menerapkan aturan otomatis dari hasil simulasi, integrasi AI/MCP, dan simulasi lintas Fleet.

## 2. Bagian A: uji blokir

### 2.1 Cara kerja

GUI menulis blok bertanda di setiap frontend publik (`http_in`, `https_in`):

```
    # haproxy-gui:probe begin                  (di awal frontend, sebelum http-request pertama)
    bind unix@/var/lib/haproxy/gui-probe-http_in.sock accept-proxy name gui_probe user root group haproxy mode 660
    http-request set-log-level silent if { so_name gui_probe }
    # haproxy-gui:probe end
    ...
    # haproxy-gui:blocklist begin ... end      (sudah ada)
    # haproxy-gui:probe-answer begin           (tepat setelah blok blocklist)
    http-request return status 204 if { so_name gui_probe }
    # haproxy-gui:probe-answer end
```

GUI membuka socket itu, mengirim header PROXY protocol v1 dengan alamat sumber IP yang diuji,
lalu satu request HTTP dengan `Host: gui-probe.invalid`. HAProxy memakai alamat itu sebagai
`src`, sehingga aturan yang dievaluasi adalah aturan produksi. 204 dijawab setelah aturan
blokir, jadi request uji tidak pernah mencapai backend. `set-log-level silent` mencegah
request uji masuk log dan menaikkan hitungan "Ditolak" atau memicu detektor.

Pemasangan lewat jalur apply yang ada (staging, `haproxy -c`, reload, rollback), dengan tombol
"Pasang uji blokir". Tombol hanya aktif kalau blok blocklist sudah terpasang. Pemasangan
idempoten dan bisa dilepas. Melepas blok blocklist juga melepas blok uji.

Hasil percobaan di container sekali pakai, HAProxy 2.8.34, 2026-12-23: IP terblokir 403, IP
bersih 204, IP di blocklist dan allowlist 204, jalur Cloudflare terblokir 403 dan bersih 204.
Versi 3.4.10 (sama dengan server 2) dan 2.8.33 lulus kasus yang sama lewat
`scripts/test_haproxy.sh`, termasuk socket tetap jalan setelah reload dan request uji tidak masuk log.

### 2.2 Yang diuji per target

Untuk setiap frontend, dua jalur:

- **Langsung:** `src` = target.
- **Cloudflare:** `src` = satu alamat dari `haproxycfg.CloudflareCIDRs`, header
  `CF-Connecting-IP` = target.

Setiap putaran juga mengirim **kontrol** `192.0.2.1` (alamat dokumentasi). Untuk target CIDR,
yang diuji adalah alamat pertama dan terakhir. IPv6 memakai `PROXY TCP6`. GUI juga bertanya ke
memori HAProxy dengan `get acl` apakah target cocok dengan blocklist dan allowlist.

### 2.3 Putusan

Diperiksa berurutan; baris pertama yang cocok dipakai.

| Kondisi | Status | Arti |
|---|---|---|
| Blok blocklist atau blok uji tidak ada di frontend | `not_installed` | Belum dipasang |
| Socket tidak bisa dibuka, timeout, atau jawaban selain 403/204 | `unknown` | Belum bisa diuji, dengan alasannya |
| Kontrol tidak dijawab 204 | `unknown` | Ada aturan lain yang menjawab semua orang |
| Target cocok dengan allowlist | `allowlisted` | Dikalahkan allowlist |
| Ada jalur yang dijawab 204 | `leak` | Bocor, sebutkan frontend dan jalurnya |
| Semua jalur 403 dan `get acl` cocok | `proven` | Terbukti |
| Semua jalur 403 tetapi `get acl` tidak cocok | `unknown` | Ditolak oleh aturan lain |

Status gabungan satu target adalah yang terburuk dari semua frontend, dengan urutan `leak`,
`not_installed`, `unknown`, `allowlisted`, `proven`.

### 2.4 Bukti dari log

Uji aktif membuktikan aturannya, log membuktikan kenyataannya. Untuk setiap target yang sedang
diblokir, GUI mencari request di log aktif yang diterima lebih dari 5 detik setelah target mulai
terbukti (`proven_since`), paling lama satu jam ke belakang, dan dilayani backend (`Server` bukan
`<NOSRV>`). Bila ada, statusnya `leak` dengan contoh waktu, host, dan path. Batas satu jam membuat
status pulih sendiri setelah penyebabnya diperbaiki. Hanya target berstatus `proven` yang
diperiksa, dan frontend GUI (`https_gui_in`) dikecualikan. Pengunjung lewat Cloudflare tidak
terlihat di sini karena log mencatat alamat Cloudflare.

`proven_since` adalah awal rentang terbukti yang tidak terputus menurut uji aktif. Nilainya
dihapus saat uji aktif menghasilkan `leak`, `not_installed`, atau `allowlisted`, dan barisnya
dihapus saat blokir dicabut. `unknown` tidak mengubahnya, karena reload HAProxy bisa memutus uji
sebentar. `policy_actions.executed_at` tidak dipakai: aksi bisa dijalankan sebelum aturan deny
terpasang, dan trafik di antaranya akan salah dihitung sebagai bocor.

Request yang dijawab redirect 301 bukan kebocoran karena tidak mencapai backend. Ini terjadi di
`http_in`: `redirect scheme https` dievaluasi sebelum blok blocklist, jadi IP terblokir
mendapat 301 di port 80, lalu 403 di port 443.

### 2.5 Kapan diuji

- Setelah setiap blokir, dari Policy Engine maupun halaman ACL. Uji berjalan asinkron, dan
  kegagalan uji tidak membatalkan blokir.
- Tiap 10 menit, paling banyak 200 target per putaran, yang paling lama belum diuji lebih dulu.
- Tombol "Uji sekarang" per baris dan untuk semua.

Status `leak` mengirim satu peringatan lewat jalur alert yang ada. Peringatan berikutnya untuk
target yang sama hanya dikirim setelah statusnya sempat berubah. Bila lebih dari 5 target
baru bocor dalam satu putaran, dikirim satu peringatan gabungan.

### 2.6 Tampilan

Halaman IP Diblok mendapat kolom **Terbukti** berisi status dan waktu uji terakhir. Teks
"ditolak" di kolom Status hanya muncul untuk `proven`; status lain memakai label dari tabel
2.3. Ringkasan di atas tabel: "12 terbukti, 1 bocor, 2 belum bisa diuji".

Bila `/usr/local/sbin/haproxy-gui-fwsync` ada di host, halaman menulis bahwa paket juga bisa dibuang
sebelum mencapai HAProxy, sehingga hitungan "Ditolak" bisa 0 walau blokir bekerja. Lapisan
firewall sendiri tidak diberi status terbukti.

### 2.7 Komponen

| Unit | Tugas |
|---|---|
| `internal/haproxycfg/probe.go` | Pasang, lepas, dan deteksi blok uji. Fungsi teks murni |
| `internal/blockproof/probe.go` | Kirim satu request lewat socket, kembalikan kode status |
| `internal/blockproof/verdict.go` | Tabel 2.3 sebagai fungsi murni |
| `internal/blockproof/prover.go` | Jadwal, batas, pembacaan log, penyimpanan, alert |
| `internal/runtime/client.go` | Tambah `MatchACL(file, ip)` (`get acl`), hanya membaca |
| `internal/store/blockproof.go` | Tabel `block_proofs(target PRIMARY KEY, status, detail, proven_since, checked_at)` |
| `internal/web/blocked.go`, `blocked.html` | Kolom dan tombol |

Rute: `POST /api/blocklist/probe` (`runtime_control`, CSRF) dan
`POST /api/blocklist/probe/install` (`manage_config`, CSRF). Hasil juga masuk ke
`/api/v1/blocked` sebagai `proof_status` dan `proof_checked_at`. Pemasangan dan uji manual masuk
audit; uji berkala tidak.

### 2.8 Keamanan

- Socket menerima alamat sumber palsu, jadi aksesnya dibatasi ke root dan grup `haproxy`.
  Tidak ada port TCP yang dibuka.
- Aturan `return` hanya berlaku untuk `so_name gui_probe`; trafik publik tidak bisa memicunya.
- Target divalidasi dengan `netip` sebelum masuk header PROXY, sehingga tidak bisa menyisipkan
  baris baru.

## 3. Bagian B: mesin waktu trafik

### 3.1 Aturan yang bisa disimulasikan

1. **Rate limit per pool:** batas, abaikan Cloudflare, kecualikan file statis. Field sama dengan
   `haproxycfg.RateLimitSpec`. Batas dihitung per **10 detik**, seperti aturan aslinya.
2. **Blokir IP/CIDR:** daftar alamat, dengan allowlist saat ini tetap berlaku.
3. **Ambang detektor:** memakai `security.Replay` yang sudah ada dengan `Thresholds` pengganti.

### 3.2 Sumber data

File log aktif ditambah rotasinya di folder yang sama (`haproxy.log.1`, `haproxy.log-YYYYMMDD`,
dan versi `.gz`). Halaman menampilkan rentang yang benar-benar tersedia. File yang tidak bisa
dibaca user `haproxy-gui` dilewati dan disebutkan. Aplikasi tidak meminta hak tambahan.

### 3.3 IP asli di belakang Cloudflare

Log hanya mencatat alamat koneksi, jadi pengunjung lewat Cloudflare tercatat sebagai Cloudflare.
Satu blok bertanda baru mencatat alamat aslinya, dipasang di awal `http_in` dan `https_in` dan
setelah capture yang sudah ada:

```
    # haproxy-gui:client-ip begin
    acl gui_cip_cf src <CloudflareCIDRs>
    http-request set-var-fmt(txn.gui_cip) "cf=%[req.hdr_ip(CF-Connecting-IP)]" if gui_cip_cf
    http-request capture var(txn.gui_cip) len 48 if gui_cip_cf
    # haproxy-gui:client-ip end
```

Awalan `cf=` membuat nilai ini dikenali tanpa bergantung pada urutan capture. Itu perlu karena
`http_in` tidak mencatat `Host` dan blok sidik jari belum tentu terpasang. Parser mengisi field
baru `Line.RealIP` hanya bila nilai terakhir berbentuk `cf=<IP valid>` **dan** alamat koneksi ada
di rentang Cloudflare. `ClientIP` tidak berubah, supaya detektor yang ada tidak ikut berubah.

Baris dari Cloudflare tanpa `RealIP` (semua log lama) dihitung sebagai **tidak bisa dinilai**.
Baris itu tidak ikut simulasi dan persentasenya ditampilkan di atas hasil.

### 3.4 Mesin simulasi

**Rate limit** meniru HAProxy, bukan menghitung jendela biasa:

- Hanya request dengan `Backend` = pool yang dihitung, termasuk yang dulu dijawab 429.
- Laju memakai rumus penghitung HAProxy: hitungan periode berjalan ditambah hitungan periode
  sebelumnya dikali sisa waktu, dengan periode 10 detik per IP. Entri kedaluwarsa setelah 30
  detik tanpa aktivitas.
- Pemeriksaan dilakukan sebelum penghitungan. Request yang ditolak tidak menambah hitungan.
- Waktu dibaca sampai milidetik dan request diurutkan menurut waktu terima, karena HAProxy
  menulis log saat request selesai.
- Host di `ratelimit_host.map` dikeluarkan, karena 429-nya bukan akibat batas laju.

**Blokir IP/CIDR** mencocokkan `RealIP` bila ada, selain itu `ClientIP`, lalu allowlist.

**Detektor** dibatasi satu hari dan 200.000 baris, sama dengan replay yang ada.

### 3.5 Hasil

- Request dan IP yang akan ditolak, dalam jumlah dan persentase dari trafik yang dinilai.
- Grafik per jam: diterima dan ditolak.
- 100 IP teratas: request, ditolak, laju tertinggi, negara, dan label.
- **Label "kemungkinan pelanggan asli"** diberikan bila semua syarat terpenuhi: minimal 10
  request di rentang itu, minimal 80% dijawab 2xx atau 3xx, tidak ada kejadian keamanan tingkat
  medium ke atas, dan tidak ditandai jahat di intel IP. Syaratnya ditulis di halaman, karena ini
  perkiraan dan bukan kepastian.
- Perbandingan: untuk rate limit, hasil juga dihitung pada 0,5x, 1x, dan 2x batas yang diminta.

**Akurasi.** Aturan rate limit yang sedang aktif di pool disimulasikan juga, lalu dibandingkan
dengan 429 `<NOSRV>` yang tercatat: jumlah request serta berapa IP yang cocok, terlewat, dan
kelebihan. Rentangnya dimulai dari perubahan rate limit terakhir pool itu di audit log. Bila
tidak ada 429 atau tidak ada aturan aktif, halaman menulis "akurasi belum bisa dinilai".

Halaman juga menulis dua keterbatasan: request yang dulu sudah ditolak di frontend tidak muncul
di pool, dan pengunjung nyata bisa berperilaku lain setelah ditolak.

### 3.6 Menjalankan

- Satu simulasi pada satu waktu; permintaan kedua dijawab 409 dengan pesan yang jelas.
- Berjalan di latar belakang dengan progres dan tombol batal, batas waktu 10 menit.
- Log dibaca mengalir. Yang disimpan di memori hanya catatan ringkas (waktu, nomor IP, status),
  maksimal 2 juta request. Lebih dari itu, simulasi berhenti dan meminta rentang lebih pendek.
  Ini menjaga proses di bawah `MemoryLimit=512M` pada unit systemd.
- Lima hasil terakhir disimpan di memori proses dan hilang saat restart.

### 3.7 Komponen

| Unit | Tugas |
|---|---|
| `internal/haproxylog/archive.go` | Temukan dan baca file log beserta rotasinya, termasuk gzip |
| `internal/haproxycfg/clientip.go` | Pasang, lepas, deteksi blok 3.3 |
| `internal/timemachine/ratelimit.go` | Penghitung laju dan simulasi 429 |
| `internal/timemachine/blocklist.go` | Simulasi blokir IP/CIDR |
| `internal/timemachine/report.go` | Ringkasan, label, akurasi |
| `internal/timemachine/job.go` | Satu pekerjaan, progres, batal |
| `internal/web/timemachine.go`, `timemachine.html` | Halaman dan API |

Rute: `GET /security/simulate`, `POST /api/simulate`, `GET /api/simulate/{id}`,
`POST /api/simulate/{id}/cancel`. Semua butuh `view_security`; POST juga CSRF. Pemasangan blok
3.3 butuh `manage_config`. Halaman ini dibuka dari Pusat Keamanan dan dari form rate limit pool.

Tombol **Terapkan** membuka form rate limit atau blokir yang sudah ada dengan nilai terisi, dan
hanya tampil untuk peran yang boleh memakai form itu. Simulasi tidak punya jalur ke HAProxy.

## 4. Pengujian

- **Unit A:** pasang/lepas blok uji (idempoten, posisi, ditolak tanpa blocklist), setiap baris
  tabel 2.3, header PROXY untuk IPv4 dan IPv6, target tidak valid ditolak, alert hanya sekali.
- **Integrasi A:** HAProxy asli 2.8 dan 3.4 di container: enam kasus terblokir, bersih,
  allowlist, Cloudflare terblokir, Cloudflare bersih, dan aturan deny dilepas (harus `leak`).
  Pastikan request uji tidak muncul di log.
- **Unit B:** penghitung laju di sekitar batas, request ditolak tidak dihitung, urutan log acak,
  file statis, allowlist, baris Cloudflare tanpa `RealIP`, gzip, batas 2 juta, pembatalan.
- **Integrasi B:** beban yang sama dikirim ke HAProxy asli dan ke simulasi dari log-nya. Jumlah
  429 harus berselisih paling banyak 5%.
- **Regresi:** log tanpa blok baru menghasilkan `Line` yang sama seperti sekarang.

## 5. Urutan rilis

1. **A1:** uji HAProxy 3.4, blok config, probe, putusan, kolom Terbukti, tombol uji.
2. **A2:** uji otomatis, bukti dari log, alert.
3. **B1:** pencatatan IP asli Cloudflare. Dirilis lebih awal supaya data mulai terkumpul.
4. **B2:** arsip log, simulasi rate limit dan blokir, halaman hasil, akurasi.
5. **B3:** ambang detektor.

Setiap tahap dipasang di server 2 dulu, lalu server 1. Bagian A dan Bagian B masing-masing
mendapat rencana implementasi sendiri.

Log di server (dicek 2026-12-23): server 1 menyimpan sekitar 10 hari (`haproxy.log-YYYYMMDD.gz`),
server 2 sekitar 7 hari (`haproxy.log.1`, `.2.gz` sampai `.7.gz`). Semua file bisa dibaca
`haproxy-gui`. Rentang penuh di server 1 mungkin melewati batas 2 juta request di 3.6.
