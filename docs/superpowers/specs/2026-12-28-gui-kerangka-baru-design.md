# Kerangka GUI baru (Tahap 1): rancangan

Tanggal: 28 Desember 2026. Status: menunggu tinjauan.

## Tujuan

Seluruh GUI Konsol Gateway dibuat semirip mungkin dengan empat gambar acuan (panel "MATORI_NET"). Pekerjaan dibagi enam tahap. Dokumen ini hanya merinci Tahap 1: menu, header, pemilih domain, rentang waktu, warna, huruf, dan kartu, pada semua halaman, dalam tema terang dan gelap.

Tahap 1 berhasil bila:

1. Semua halaman memakai kerangka baru di kedua tema.
2. Tidak ada fungsi, rute, atau hak akses yang hilang.
3. Tidak ada halaman yang bergeser ke samping pada lebar 1280 px dan 375 px.
4. Setiap angka di layar berasal dari server. Data yang belum ada tidak digantikan angka contoh.
5. `haproxy.cfg` dan file map tidak ditulis. Trafik pengunjung tidak tersentuh.

## Enam tahap

| Tahap | Isi | Risiko trafik |
|---|---|---|
| 1. Kerangka | Dokumen ini | Tidak ada |
| 2. Ringkasan dan Serangan | Diagram jalur permintaan, daftar teratas, filter, grafik, CSV, rekap per jam untuk 7 hari. HAProxy harus mencatat lapisan mana yang menolak | Rendah |
| 3. Trafik | Peta 2D dan globe 3D tingkat negara, jumlah per benua, daftar langsung | Tidak ada |
| 4. Blokir negara dan jaringan | Aturan baru di HAProxy | Sedang |
| 5. Bot dan AI | Deteksi dan aturan bot | Sedang |
| 6. Uji browser | Halaman tantangan untuk pengunjung | Tinggi |

Tahap 2 sampai 6 masing-masing mendapat spec sendiri. Keputusan yang mengikat semuanya:

- Nama dan logo tetap Konsol Gateway.
- Lapisan yang belum dibuat tampil abu-abu bertulisan "Belum aktif", tanpa angka.
- Lapisan pelindung baru selalu mulai dari mode "Hanya mencatat".
- Uji browser mati sejak awal. API, webhook, dan `oms.cni.net.id` dikecualikan.
- Pengunjung lewat Cloudflare dinilai dari `CF-Connecting-IP`.
- Data ditampilkan per server. Penggabungan lewat Fleet menyusul.
- Lapisan "Site login", VPN, Plugins, dan Cache pada gambar tidak dibuat.

## Hubungan dengan spec sebelumnya

Dokumen ini menggantikan bagian berikut dari `2026-12-12-command-center-ui-design.md`: empat grup menu, susunan header, dan larangan huruf web. Aturan lain di sana tetap berlaku: tema bawaan gelap, tanpa framework JavaScript baru, tanpa atribut `style=` baru, semua warna lewat token, dan grafik SVG yang dibuat server.

## Rancangan

### 1. Menu

Daftar menu pindah dari markup ke data Go di `internal/web/nav.go`. Setiap butir berisi kunci halaman, alamat, ikon, kunci terjemahan, dan hak akses yang dibutuhkan. Sidebar dan remah jalan (breadcrumb) membaca daftar yang sama. Grup tanpa butir yang boleh dilihat tidak ditampilkan.

| Grup | Butir | Alamat | Hak akses |
|---|---|---|---|
| Pantau | Ringkasan | `/` | semua |
| | Serangan | `/security` | `view_security` |
| | Trafik | `/traffic` | semua |
| | Log trafik | `/logs` | `view_logs` |
| Situs | Domain | `/domains` (baru) | semua |
| | Pool | `/pools` | semua |
| | Node | `/nodes` | semua |
| | Sertifikat | `/certs` | semua |
| | Aturan & rute | `/acl` | semua |
| | Batas laju | `/queue` | `view_queue` |
| Keamanan | Pusat Keamanan | `/secops` | `view_security` |
| | IP Diblok | `/security/blocked` | `view_security` |
| | Tanya AI | `/ask` | `view_security` |
| Sistem | Konfigurasi | `/config` | `manage_config` |
| | Halaman error | `/config/error-pages` | `manage_config` |
| | Fleet | `/fleet` | `view_security` |
| | Integrasi dan AI | `/ai-integrations` | `manage_settings` |
| | Pengguna | `/users` | `manage_users` |
| | Jejak audit | `/audit` | `view_audit` |
| | Pengaturan | `/settings` | `manage_settings` |

Hak akses di tabel sama dengan yang berlaku sekarang. Tabel ini hanya mengatur apa yang ditampilkan; pemeriksaan pada rute tidak berubah.

"Serangan" membuka halaman Kejadian yang ada sekarang, sampai Tahap 2 menggantinya. Laporan mingguan tetap dibuka dari halaman itu. Halaman error memakai kunci halaman sendiri, tidak lagi menyalakan menu Konfigurasi.

WAF, Aturan otomatis, dan Insiden tidak punya butir di sidebar. Ketiganya dibuka lewat baris tab Pusat Keamanan yang sudah ada: Perhatian, Kejadian, Insiden, Aturan otomatis, WAF, Jejak audit. Tab "Policy" berganti nama menjadi "Aturan otomatis". Di ketiga halaman itu butir Pusat Keamanan menyala, dan remah jalan menulis induknya, misalnya "Semua domain / Pusat Keamanan / WAF". Alamat halaman tidak berubah.

### 2. Sidebar

Dari atas ke bawah:

- Logo dan nama Konsol Gateway.
- Kartu pemilih domain (bagian 4).
- Grup menu dengan judul kecil, ikon garis, dan butir aktif berlatar biru muda.
- Kartu kesehatan server: nama server, titik hijau atau merah untuk koneksi HAProxy, lalu CPU dan memori dengan angka dan garis kecil 15 menit terakhir.
- Kartu pengguna: email, peran, pilihan bahasa, dan tombol keluar.

Tombol di header menciutkan sidebar menjadi ikon saja. Pilihan itu disimpan di browser. Dalam keadaan ciut, setiap ikon tetap punya nama yang dibaca pembaca layar dan muncul sebagai tooltip. Di bawah 900 px sidebar menjadi laci seperti sekarang.

Data CPU dan memori diambil oleh satu pengumpul di latar setiap 15 detik dan disimpan di memori, paling banyak 60 titik. Pengumpul memakai `sysinfo.Sampler` miliknya sendiri, karena `CPUPercent` menghitung selisih dari panggilan sebelumnya dan akan saling mengganggu dengan dasbor bila dipakai bersama. Sebelum ada dua titik, kartu menulis "Mengumpulkan data". Bila `/proc` tidak terbaca, bagian CPU dan memori disembunyikan. Angka diperbarui saat halaman dimuat, tidak dengan polling.

### 3. Header dan kaki halaman

Header berisi, dari kiri: tombol sidebar, remah jalan "Semua domain / Trafik", rentang waktu (hanya pada halaman yang mendukung), kotak cari, tombol tema, dan lonceng dengan jumlah hal yang perlu perhatian. Ikon alarm pada gambar tidak dibuat, karena isinya sama dengan lonceng.

Kotak cari mengirim `GET /search?q=` dan mengarahkan:

1. IP yang sah ke `/security/ip/{ip}` bila pengguna punya `view_security`.
2. Domain yang ada di file map ke `/traffic?site=...`.
3. Selain itu ke `/logs?q=...`.

Kotak cari hanya tampil untuk peran dengan `view_logs`, dan rute `/search` meminta hak yang sama. Tujuan selalu alamat internal yang disusun server, dengan isi pencarian di-escape, sehingga tidak bisa dipakai mengarahkan ke situs lain.

Judul halaman dan satu kalimat penjelas tetap berada di isi tiap halaman. Kaki halaman menampilkan "Versi panel" dari `main.version`.

### 4. Pemilih domain

Daftar domain dibaca dari `hosts_http.map` dan `hosts_https.map`, digabung, dijadikan huruf kecil, dan diurutkan. Hasilnya disimpan 30 detik. Kartu menampilkan "Semua domain" dan "N domain dipantau", atau domain yang sedang dipilih. Daftarnya punya kotak saring dan tetap bisa dipakai tanpa JavaScript.

Pilihan disimpan di alamat halaman, `?site=oms.cni.net.id`, sehingga tautan bisa dibagikan dan dua tab bisa memantau domain berbeda.

Pada Tahap 1 hanya Trafik dan Log trafik yang bisa disaring per domain, karena hanya log akses yang mencatat nama host. Aturannya:

- Di Trafik dan Log trafik, memilih domain menyaring halaman itu.
- Di halaman lain, memilih domain membuka `/traffic?site=...`.
- Tautan menu ke Trafik dan Log trafik membawa domain dan rentang yang sedang dipilih.
- Halaman yang tidak menyaring selalu menampilkan "Semua domain". GUI tidak boleh memberi kesan bahwa sebuah angka sudah disaring padahal belum.

Domain yang tidak ada di file map diabaikan, dan halaman menampilkan pemberitahuan "Domain tidak dikenal, menampilkan semua domain". Pencocokan memakai kolom `Host` pada log, tanpa port dan tanpa membedakan huruf besar. Baris log tanpa host hanya dihitung pada "Semua domain".

Bila kedua file map tidak terbaca, kartu menulis "Daftar domain tidak terbaca" dan halaman lain tetap berjalan.

### 5. Rentang waktu

Pilihannya 1 jam (bawaan) dan 24 jam, lewat `?range=1h` atau `?range=24h`. Nilai lain dianggap 1 jam. Rentang 7 hari menunggu rekap per jam di Tahap 2, jadi tidak ditampilkan.

Pada Log trafik, tanggal yang diisi pengguna menang atas rentang. Selama tanggal terisi, pilihan rentang ditampilkan nonaktif.

**Perbaikan yang ikut di sini.** Grafik di halaman Trafik saat ini tidak menunjukkan data sebenarnya. `internal/web/traffic.go` mengisi setiap titik dengan total permintaan dibagi sepuluh, sehingga garisnya selalu datar, dan ringkasannya hanya menghitung 1.000 baris log terakhir. Keduanya diganti dengan hitungan nyata untuk rentang yang dipilih: ember 1 menit untuk 1 jam, ember 15 menit untuk 24 jam.

Log dibaca sekali secara berurutan dan langsung dijumlahkan, tanpa menyimpan semua baris di memori. Hasilnya disimpan 30 detik per pasangan domain dan rentang, paling banyak 32 pasangan. Permintaan bersamaan untuk pasangan yang sama menunggu satu pembacaan. Daftar teratas dibatasi 10.000 nilai berbeda per kolom; bila batas tercapai, halaman menulis bahwa daftar teratas adalah perkiraan. Jumlah total tetap tepat.

Hanya file log aktif yang dibaca. Bila baris tertuanya lebih baru dari awal rentang, misalnya setelah logrotate, halaman menulis "Data tersedia sejak 03:12". Bagian grafik sebelum waktu itu dibiarkan kosong, bukan digambar nol.

### 6. Halaman Domain

`/domains` adalah halaman baru yang hanya membaca. Kolomnya: domain, pool HTTP, pool HTTPS, status node pool (jumlah aktif dari total), dan tautan "Lihat trafik" serta "Kelola". "Kelola" membuka halaman pool, tempat perubahan domain dilakukan sekarang. Domain yang menunjuk pool yang tidak ada di `haproxy.cfg` diberi tanda "Pool tidak ditemukan", karena pengunjungnya mendapat 503.

### 7. Warna, huruf, dan kartu

| Token | Terang | Gelap | Pemakaian |
|---|---|---|---|
| `--bg` | `#f5f7fb` | `#0a1020` | Latar halaman |
| `--surface` | `#ffffff` | `#101a2e` | Kartu, sidebar |
| `--accent` | `#0b5fe0` | `#5b9bff` | Aksi, menu aktif, garis utama |
| `--bad` | `#b80f3f` | `#ff7a93` | Diblokir, gagal |
| `--warn` | `#a84a00` | `#f5a524` | Diperiksa, perlu perhatian |
| `--ok` | `#0b7068` | `#2dd4bf` | Aktif, sehat |

Nama token yang ada tidak berubah, sehingga halaman lama ikut berubah tanpa disunting. Setiap warna status selalu ditemani teks atau ikon.

Tema gelap tetap menjadi bawaan. Tema terang, yang mengikuti gambar, dipilih lewat tombol tema. Pilihan yang sudah tersimpan di browser tetap menang.

Kartu memakai `--surface`, bergaris tipis, bersudut 14 px, dengan bayangan sangat tipis di tema terang dan tanpa bayangan di tema gelap. Tab memakai garis bawah. Filter memakai chip. Pilihan ganda pendek memakai tombol bersegmen.

Huruf: Plus Jakarta Sans (lisensi SIL OFL 1.1), satu file variabel woff2 subset Latin, disajikan dari `/static` bersama teks lisensinya. Pengguna sudah setuju memakai huruf ini; sumber dan ukuran file disebutkan sebelum diunduh. Bila file gagal dimuat, browser memakai huruf sistem. Bahasa Mandarin dan Jepang selalu memakai huruf sistem.

### 8. Lembar gaya

CSS pindah dari `layout.html` ke `cmd/haproxy-gui/static/app.css`. Alamatnya diberi sidik isi (`/static/app.css?v=<hash>`) supaya browser tidak memakai gaya lama setelah pembaruan. `login.html` memakai file yang sama, sehingga halaman masuk ikut tema.

Warna yang tertulis langsung di 7 template (di luar definisi token) diganti token. Kelas `u-...` yang memakai latar putih transparan atau biru tua tetap ikut diganti, karena tidak terlihat atau terlalu gelap di tema terang. Kelas `u-...` lain tidak dirapikan pada tahap ini. Atribut `style=` hanya dibuang bila berisi warna; jumlahnya tidak boleh naik.

## Bagian kode

| File | Tanggung jawab |
|---|---|
| `internal/web/nav.go` (baru) | Daftar menu, saringan hak akses, remah jalan |
| `internal/web/scope.go` (baru) | Membaca `site` dan `range`, memvalidasi, menyusun tautan |
| `internal/web/sites.go` (baru) | Daftar domain dari file map, dengan simpanan 30 detik |
| `internal/web/domains.go` (baru) | Halaman `/domains` |
| `internal/web/search.go` (baru) | Pengarah `/search` |
| `internal/sysinfo/history.go` (baru) | Pengumpul CPU dan memori |
| `internal/traffic/window.go` (baru) | Hitungan satu lintasan per rentang dan domain |
| `internal/web/chrome.go` | Menambah menu, cakupan, kesehatan server, versi |
| `internal/web/traffic.go`, `logs.go` | Memakai cakupan |
| `templates/layout.html`, `login.html`, `domains.html` | Kerangka, halaman masuk, halaman baru |
| `static/app.css`, `static/app.js` | Gaya; ciutkan sidebar dan saring domain |

`NewChrome(r, active)` tetap memakai tanda tangan yang sama, sehingga handler lain tidak perlu diubah.

Teks baru mendapat kunci Indonesia dan Inggris. Mandarin dan Jepang memakai cadangan yang ada.

## Pengujian

- Menu: setiap dari 8 peran melihat tepat butir menurut tabel di bagian 1; tab Pusat Keamanan memuat WAF, Aturan otomatis, dan Insiden; grup kosong hilang; setiap alamat di daftar punya rute.
- Cakupan: domain tidak dikenal, huruf besar, port, dan nilai rentang yang salah.
- Hitungan trafik: jumlah per ember sama dengan total, saringan domain, log yang mulai di tengah rentang, log kosong, dan baris rusak.
- Pencarian: IP, domain, teks bebas, `//situs-lain`, dan pengguna tanpa hak akses.
- Kontras: tes membaca token dari `app.css` dan memastikan pasangan teks dan latar minimal 4,5:1 di kedua tema. Nilai warna di atas boleh digeser sedikit bila tes ini gagal.
- Warna langsung: tes menolak nilai heksadesimal di template, kecuali pratinjau halaman error yang memang meniru halaman pengunjung.
- Tes template yang ada tetap lulus. Tes yang mengunci grup menu lama dan letak CSS di `layout.html` disesuaikan dengan dokumen ini.
- Pemeriksaan visual semua halaman pada 1280 px dan 375 px, di kedua tema, dibandingkan dengan gambar acuan.
- Waktu buka `/traffic?range=24h` diukur dengan log 200.000 baris. Sasaran: pembacaan pertama di bawah 3 detik.

## Rilis

Satu rilis, dipasang di server 2 lebih dulu, lalu server 1 setelah diperiksa. `apply-release.sh` membuat snapshot, sehingga versi lama bisa dikembalikan. HAProxy tidak perlu dimuat ulang untuk perubahan ini.

## Risiko

- Mengganti token mengubah semua halaman sekaligus. Penangkalnya tes warna langsung dan pemeriksaan visual setiap halaman.
- Menu berpindah tempat, dan tiga halaman keamanan kini satu klik lebih jauh. Alamat halaman tidak berubah, jadi bookmark dan tautan notifikasi tetap berlaku.
- Membaca log 24 jam memakai CPU server yang juga menjalankan HAProxy. Penangkalnya simpanan 30 detik dan satu pembacaan pada satu waktu.

## Di luar Tahap 1

Diagram jalur permintaan, peta, globe, filter serangan, ekspor CSV, rentang 7 hari, saringan domain pada data keamanan, penggabungan dua server, dan aturan HAProxy baru.
