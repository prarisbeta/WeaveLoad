# Halaman Trafik: globe sebagai isi utama dan daftar langsung

Tanggal: 29 Desember 2026. Status: menunggu tinjauan.
Lanjutan dari [Tahap 3, peta asal permintaan](2026-12-28-gui-peta-trafik-design.md). Acuan: gambar layar "Traffic" (panel MATORI_NET).

## Tujuan

Halaman Trafik tampil seperti gambar acuan: globe di atas, dengan permintaan yang sedang masuk terlihat di bawahnya.

Berhasil bila:

1. Panel globe adalah hal pertama sesudah judul.
2. Permintaan baru muncul di daftar paling lambat 5 detik sesudah tercatat di log.
3. Halaman tetap tidak memuat apa pun dari luar server, tanpa dependensi baru.
4. Setiap angka berasal dari server.
5. `haproxy.cfg` dan file map tidak ditulis.

## Susunan halaman

Dari atas: judul dan kalimat penjelas, panel globe, daftar langsung, lalu isi lama (kartu angka, grafik, daftar teratas). Isi lama tidak diubah. Tabel negara pindah ke bawah daftar langsung dan tetap menjadi rujukan tanpa JavaScript.

Pada rentang 7 hari, isi lama tetap tersembunyi seperti sekarang; panel globe dan daftar langsung tetap tampil.

## Panel globe

Baris alat, kiri ke kanan: Peta | Globe, Henti putar | Putar, perkecil, perbesar, reset.

- Bawaan: Globe. Pilihan yang sudah tersimpan di browser tetap menang.
- Berputar sendiri, pelan (satu putaran sekitar 90 detik). Berhenti saat diseret, dan bila `prefers-reduced-motion` aktif tidak berputar sejak awal. Status henti diingat di browser.
- Perbesaran 1x sampai 3x. Reset mengembalikan pusat ke Indonesia dan 1x.
- Tambahan gambar: garis lintang-bujur tiap 20 derajat, pendar di tepi, dan titik di negara yang baru mengirim permintaan. Titik memudar dalam 10 detik.
- Berhenti menggambar saat tab tidak terlihat.
- Peta 2D tidak berputar; tombol putar dan perbesar disembunyikan di sana.

Di kanan atas panel: **Permintaan pada rentang** (total dari rekap, sama dengan dasar peta) dan **Sejak dibuka** (permintaan yang tercatat sejak halaman dimuat).

Di bawah globe: enam kotak benua (Amerika Utara, Amerika Selatan, Eropa, Afrika, Asia, Oseania), termasuk yang bernilai 0. Kotak terbesar disorot. Saringan Semua, Ditolak, Dicatat tetap ada.

## Daftar langsung

Hanya untuk `view_security`. Peran lain melihat globe dan angka, tanpa daftar, alamat IP, atau path.

- Maksimal 50 baris, terbaru di atas, satu baris per permintaan.
- Isi baris: domain dan path, kode negara, IP pengunjung, method, status, waktu dengan detik. Baris yang ditolak atau dicatat diberi lencana teks.
- Path ditampilkan tanpa query string, supaya token di URL tidak terbaca.
- Setiap IP ditautkan ke `/security/ip/{ip}`.
- Tombol **Semua | Serangan**. "Serangan" berarti ditandai lapisan, atau ditolak 403/429 sebelum mencapai server.
- Tombol **Jeda** menghentikan pembaruan daftar dan titik. "Sejak dibuka" tetap benar sesudah dilanjutkan.
- Saringan domain di header berlaku juga di sini.

## Data

Satu rute baru: `GET /api/traffic/live?after=<posisi>&site=<domain>`, JSON.

- `posisi` adalah jumlah byte log yang sudah dibaca. Tanpa `after`, server membaca 64 KB terakhir untuk mengisi daftar dan mengembalikan posisi sekarang, dengan hitungan baru 0.
- Dengan `after`, server hanya membaca byte sesudahnya. Baris yang belum lengkap ditinggal untuk panggilan berikutnya.
- Bila file lebih kecil dari `after` (logrotate), pembacaan mulai dari awal file baru.
- Sekali panggilan paling banyak membaca 1 MB. Bila lebih, bagian lama dilewati dan jawaban diberi tanda `terlewat`; "Sejak dibuka" lalu ditulis dengan akhiran "+".
- Jawaban: `posisi`, `baru` (jumlah permintaan baru), `terlewat`, `negara` (hitungan per negara dari yang baru, untuk titik globe), dan `baris` (hanya untuk `view_security`).
- IP pengunjung: alamat dari Cloudflare hanya dipercaya bila sambungannya dari alamat Cloudflare, sama seperti mesin waktu trafik.
- Negara dicari dari database GeoIP yang sudah ada.

Browser memanggilnya tiap 5 detik, hanya selama tab terlihat. Log tidak pernah dibaca utuh oleh rute ini.

## Keadaan khusus

| Keadaan | Yang tampil |
|---|---|
| GeoIP tidak aktif | Petunjuk `KONSOLGW_GEOIP=dbip` di panel globe; daftar langsung tetap jalan tanpa kode negara |
| Log tidak bisa dibaca | "Daftar langsung tidak tersedia"; bagian lain tetap tampil |
| Panggilan gagal | Daftar lama tetap tampil, bertanda "Terputus, mencoba lagi" |
| Sesi habis | Pembaruan berhenti dan halaman meminta masuk lagi |
| Tanpa JavaScript | Peta 2D dan tabel negara; tanpa globe dan daftar langsung |

## Aturan teknis

- CSP tetap: tanpa CDN, tanpa atribut `style`.
- Teks dari log dimasukkan ke halaman hanya sebagai teks (`textContent`), tidak pernah sebagai HTML.
- Skrip globe tetap `static/map.js`; daftar langsung di file terpisah.

## Uji

- Unit: posisi dan lanjutannya, baris belum lengkap, logrotate, batas 1 MB, saringan domain, izin (tanpa `view_security` tidak ada `baris`), path tanpa query, IP pengunjung lewat Cloudflare dan header palsu.
- Browser: 1280 px dan 375 px, terang dan gelap, tanpa geser samping; semua tombol bisa dipakai dengan keyboard; `prefers-reduced-motion` menghentikan putaran.
- Waktu satu panggilan rute diukur dengan log yang bertambah 1.000 baris per 5 detik.

## Risiko

- Globe yang berputar memakai CPU di perangkat admin. Penangkalnya: tombol henti dan berhenti saat tab tersembunyi.
- Setiap admin yang membuka halaman memanggil server tiap 5 detik. Pembacaan dibatasi 1 MB per panggilan.
- Bila logging per lapisan mati, permintaan lewat Cloudflare berlokasi di server Cloudflare.

## Di luar cakupan

- Gambar bendera. Kode negara ditampilkan sebagai teks. Bendera dibutuhkan di beberapa halaman dan memerlukan file gambar baru, jadi dikerjakan terpisah.
- Rentang bawaan 24 jam: tetap 1 jam, karena berlaku untuk semua halaman.
- Kota atau titik koordinat, dan garis serangan bergerak.
- Halaman Serangan dan animasi jalur permintaan.
