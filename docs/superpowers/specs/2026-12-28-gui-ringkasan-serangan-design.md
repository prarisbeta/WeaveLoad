# Ringkasan dan Serangan (Tahap 2): rancangan

Tanggal: 28 Desember 2026. Status: menunggu tinjauan.

## Tujuan

Halaman Ringkasan (`/`) dan Serangan (`/security`) menampilkan isi seperti pada gambar acuan, dengan angka asli dari server. Orang yang membuka Ringkasan langsung tahu berapa permintaan datang, berapa yang dihentikan, oleh lapisan mana, dan dari mana.

Tahap 2 berhasil bila:

1. Setiap angka berasal dari log server. Tidak ada angka contoh atau tebakan.
2. Permintaan yang ditolak aturan buatan GUI tercatat pada lapisan yang benar.
3. Lapisan yang belum ada tampil abu-abu bertulisan "Belum aktif", tanpa angka.
4. Tidak ada fungsi, rute, atau hak akses yang hilang.
5. Tidak ada halaman yang bergeser ke samping pada lebar 1280 px dan 375 px, di tema terang dan gelap.
6. Keputusan menolak atau meloloskan permintaan tidak berubah. Penanda hanya mencatat.

## Keputusan yang sudah diambil

- GUI boleh menambah penanda di `haproxy.cfg` pada setiap aturan tolak buatannya.
- Rekap dibuat oleh pengumpul di dalam GUI dan disimpan di SQLite selama 7 hari.

## Lapisan

| Lapisan (urutan diagram) | Sumber sekarang | Kode | Tampil |
|---|---|---|---|
| Daftar IP | blok `haproxy-gui:blocklist` di frontend, dan salinan tolak blocklist di blok batas laju backend | `ip` | aktif bila bloknya ada |
| Negara dan jaringan | belum ada (Tahap 4) | | Belum aktif |
| Batas permintaan | 429 dari batas laju, termasuk ruang tunggu dan tarpit | `lim` | aktif bila ada backend berbatas laju |
| Bot dan AI | blok jebakan: path jebakan (404) dan crawler AI (403 atau 429). Deteksi penuh di Tahap 5 | `bot` | aktif bila bloknya ada |
| Cek browser | belum ada (Tahap 6) | | Belum aktif |
| Deteksi serangan | WAF | `waf` (ditolak), `waflog` (hanya dicatat) | aktif bila WAF tersambung; "Hanya mencatat" bila baris tolaknya tidak ada |

Lapisan "Site login", VPN, Plugins, dan Cache tidak dibuat.

Hasil per permintaan ada tiga: **Ditolak** (penanda lapisan yang menolak), **Dicatat** (WAF menilai serangan tetapi tidak menolak), dan **Diloloskan**. Hasil "Diperiksa" pada gambar baru ada di Tahap 6 dan tidak ditampilkan sekarang.

Permintaan berstatus 403 atau 429 tanpa penanda (dari sebelum penanda dipasang, dari aturan tulisan tangan, atau dari backend aplikasi) tidak dihitung sebagai Ditolak. Ringkasan menyebutkan sejak kapan penanda tercatat.

## Penanda di log

Setiap aturan tolak buatan GUI menulis kode lapisan ke baris log permintaan itu. Untuk pengunjung lewat Cloudflare, baris log juga memuat alamat dari `CF-Connecting-IP`, hanya bila koneksinya datang dari rentang Cloudflare. Tanpa itu daftar IP dan negara akan berisi alamat Cloudflare.

Syarat bentuk penanda:

- Tidak bisa dipalsukan lewat header kiriman pengunjung.
- Tidak menggeser empat nilai tangkapan yang sudah dibaca `haproxylog` (Host, User-Agent, Accept-Language, sidik header).
- Berjalan di HAProxy 2.8.12 (server 1) dan 3.4.10 (server 2).

Cara persisnya (tangkapan tambahan atau format log) dipastikan terhadap dokumentasi kedua versi dan `haproxy -c` saat menyusun rencana. Bila tidak ada cara yang memenuhi ketiga syarat, pekerjaan berhenti dan rancangan ini dibahas lagi.

Pemasangan:

- Tombol "Aktifkan pencatatan lapisan" di Ringkasan untuk pemegang `manage_config`, lewat jalur apply yang sudah ada (staging, `haproxy -c`, reload).
- Idempoten. Aturan yang dibuat atau diubah GUI sesudahnya langsung membawa penanda.
- Ada pilihan mencabutnya.
- Selama belum dipasang, Ringkasan menampilkan jumlah permintaan dan memberi tahu bahwa rincian lapisan belum tercatat.

Frontend GUI (`https_gui_in`) dan `stats` tidak diberi penanda dan tidak ikut dihitung.

## Pengumpul rekap

Paket baru `internal/rollup`.

- Berjalan tiap menit, membaca hanya baris log yang belum dibaca. Posisi baca disimpan, sehingga restart GUI tidak menghitung ulang.
- Saat log dirotasi, sisa file lama dibaca dulu, lalu file baru.
- Pada jalan pertama hanya log yang aktif saat itu yang dibaca.
- Menyimpan jumlah per 5 menit per domain, lapisan, dan hasil.
- Menyimpan daftar teratas per jam per domain untuk IP, jaringan (ASN), negara, halaman, dan aturan. Dibatasi 200 nilai per daftar; sisanya digabung sebagai "lainnya" agar jumlah total tetap tepat.
- Menyimpan kejadian yang Ditolak atau Dicatat, dikelompokkan per 5 menit menurut IP, domain, lapisan, dan path, dengan jumlah kali. Dibatasi 2.000 kelompok per jam.
- Menghapus data yang berumur lebih dari 7 hari lewat paket `retention`.
- Tidak boleh membuat halaman lain menunggu. Layanan dibatasi 50% CPU, jadi pembacaan awal log besar dicicil.

Daftar teratas berbutir per jam. Pada rentang 1 jam, daftar itu memakai jam berjalan dan jam sebelumnya, dan halaman menuliskannya.

Negara dan jaringan dibaca dari GeoIP yang sudah ada. Bila GeoIP mati, tab Country dan Network menjelaskan cara mengaktifkannya.

## Halaman Ringkasan

Dari atas ke bawah:

1. Kalimat "X dari Y permintaan dihentikan dalam 24 jam terakhir."
2. **Jalur permintaan**: empat negara asal terbanyak dan "Lainnya" di atas, lalu satu kartu per lapisan dengan jumlah dan persentase yang ditolaknya. Digambar dengan SVG dari server. Gerak garis memakai CSS, berhenti lewat tombol jeda, dan mati bila sistem meminta gerak dikurangi. Memilih lapisan menyaring seluruh angka di halaman (`?layer=`).
3. **Teratas**: tab IP, Network, Country, Sites, Page, Rule, dengan jumlah, persentase, dan batang. Tautan "Semua serangan".
4. **Kejadian langsung**: permintaan Ditolak dan Dicatat terbaru, diperbarui tiap 5 detik, dengan tombol jeda.
5. Isi Ringkasan yang lama (status server, pool, peringatan) dipindah ke bawah. Tidak ada yang dihapus.

## Halaman Serangan

- Kalimat "N permintaan dalam M kejadian cocok dengan filter ini."
- Tab **Semua kejadian** dan **Cek manual**. Cek manual berisi usulan blokir yang menunggu keputusan, dengan tombol yang sama dengan Pusat Keamanan.
- Filter berupa chip: domain, path, IP, negara, jaringan, lapisan, hasil. "Hapus semua" mengosongkan.
- Pilihan cepat: Semua, Konten berbahaya (WAF), Percobaan login (permintaan ke halaman login), Skor tinggi (IP berisiko tinggi menurut mesin keamanan), Hanya dicatat.
- Grafik batang bertumpuk Ditolak dan Dicatat.
- Daftar kejadian dengan negara, IP, lapisan, waktu, dan jumlah kali. Membuka satu kejadian menuju halaman IP yang sudah ada.
- **Unduh CSV** untuk hasil filter.
- **Simpan tampilan** menyimpan filter di browser (localStorage).
- Halaman Kejadian mesin keamanan yang sekarang tetap ada sebagai tab di Pusat Keamanan, dan laporan mingguan tetap bisa dibuka.

## Rentang waktu dan hak akses

- Pada kedua halaman pemilih rentang bertambah "7 hari". Halaman lain tetap 1 jam dan 24 jam.
- Pemilih domain menyaring keduanya.
- `/` tetap bisa dibuka semua peran. Peran tanpa `view_security` melihat jumlah dan diagram, tanpa daftar IP, kejadian langsung, dan tautan Serangan.
- `/security` tetap memerlukan `view_security`. Unduh CSV mengikuti hak yang sama.

Isi CSV diamankan terhadap rumus spreadsheet: nilai yang diawali `=`, `+`, `-`, atau `@` diberi awalan tanda petik.

## Yang tidak berubah

Rute lain, API `/api/v1`, mode WAF, daftar blokir, dan isi batas laju.

## Pengujian

- Penanda: tiap jenis aturan tolak membawa kodenya, pasang dua kali tidak menggandakan, cabut mengembalikan teks semula, `haproxy -c` lulus untuk `tuning/haproxy.cfg` hasil pemasangan.
- Parser: penanda terbaca, header pengunjung yang meniru penanda diabaikan, empat nilai lama tidak bergeser.
- Pengumpul: baca bertahap, restart, rotasi, batas daftar, penghapusan 7 hari.
- Halaman: filter, hak akses per peran, keadaan kosong, CSV.
- Manual di server 2: pasang penanda, blokir IP uji, picu batas laju dan jebakan, lalu cek angka naik pada lapisan yang benar.

## Urutan pemasangan

Server 2 lebih dulu. Server 1 hanya setelah Anda memeriksa server 2. Server 2 belum tentu menerima trafik pengunjung, sehingga angka yang ramai baru terlihat di server 1.

## Di luar cakupan

Peta dan globe (Tahap 3), blokir negara dan jaringan (Tahap 4), deteksi bot penuh (Tahap 5), cek browser (Tahap 6), penggabungan data antar server lewat Fleet.
