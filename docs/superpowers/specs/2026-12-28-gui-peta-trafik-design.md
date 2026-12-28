# Tahap 3: peta asal permintaan

Lanjutan dari [kerangka baru](2026-12-28-gui-kerangka-baru-design.md). Tahap 4 (blokir negara) sudah selesai; Tahap 5 (bot/AI) menyusul.

## Tujuan

Di halaman Trafik, admin melihat dari negara mana permintaan datang dan negara mana yang ditolak atau dicatat, lalu bisa memutuskan negara yang perlu diblokir.

Berhasil bila:
- warna negara mengikuti jumlah permintaan pada domain dan rentang waktu yang dipilih;
- angka yang sama terbaca di tabel tanpa JavaScript dan oleh pembaca layar;
- halaman tidak memuat apa pun dari luar server.

Di luar cakupan: kota atau titik koordinat, garis serangan bergerak, klik negara untuk memblokir, dan peta di halaman lain.

## Panel "Asal permintaan"

Ditambahkan di `GET /traffic`.

- Saringan: Semua (bawaan), Ditolak, Dicatat. Dipilih lewat parameter `map` di URL.
- Tampilan: Peta (bawaan) atau Globe. Pilihan diingat di browser.
- Peta 2D: SVG, proyeksi equirectangular.
- Globe: canvas, proyeksi ortografis. Diputar dengan seret atau tombol panah. Tidak berputar sendiri bila `prefers-reduced-motion` aktif.
- Skala warna: lima tingkat, logaritmik, dengan legenda angka. Negara tanpa permintaan berwarna netral. Tema terang dan gelap memakai token yang ada.
- Arahkan atau fokus pada negara menampilkan nama dan jumlahnya.

Di bawahnya:
- tabel negara: nama, jumlah, persen dari total yang berlokasi, urut terbanyak;
- jumlah per benua;
- jumlah permintaan tanpa lokasi (IP privat atau tidak dikenal), supaya total tidak membingungkan.

## Daftar langsung

Lima belas kejadian ditolak atau dicatat terbaru: waktu, negara, IP, domain, lapisan. Diperbarui tiap 5 detik seperti daftar di Ringkasan. Hanya untuk `view_security`; peran lain tidak menerima daftar maupun IP-nya.

## Data

- Sumber: rekap per jam `rollup_top` dimensi `country`, yang sudah dikumpulkan untuk semua permintaan dan disimpan 7 hari. Tidak ada pengumpul atau tabel baru.
- Rentang 1 jam mencakup jam berjalan dan jam sebelumnya. Panel menuliskannya, karena angkanya bisa berbeda dari grafik Trafik yang dibaca dari log.
- Rentang di luar 7 hari atau tanggal tertentu yang tidak ada rekapnya menampilkan keterangan, bukan peta kosong.
- Angka per negara terlihat semua peran, seperti isi halaman Trafik sekarang.

## Bentuk negara

- Sumber: Natural Earth `ne_50m_admin_0_countries` (domain publik).
- Disederhanakan sekali oleh skrip di repo menjadi satu file statis berisi kode ISO dua huruf, benua, dan poligon. Target paling besar 300 KB.
- File sumber tidak disimpan di repo.
- Kode yang tidak punya bentuk tetap muncul di tabel.

## Keadaan khusus

| Keadaan | Yang tampil |
|---|---|
| GeoIP tidak aktif | Petunjuk `KONSOLGW_GEOIP=dbip`, tanpa peta |
| Belum ada data | "Belum ada permintaan berlokasi pada rentang ini" |
| Rekap gagal dibaca | Galat; bagian lain halaman tetap tampil |
| Tanpa JavaScript | Peta 2D dan tabel; tanpa globe dan tanpa pembaruan |

## Aturan teknis

- CSP tetap: tanpa CDN, tanpa dependensi baru, tanpa atribut `style`.
- Nama negara dan data lain dari log selalu di-escape.
- Atribusi DB-IP tampil di panel.

## Uji

- Unit: pengelompokan per benua, tingkat warna, saringan `map`, kode tak dikenal, izin daftar langsung, keadaan khusus.
- File bentuk: semua kode di `isoCountries` yang punya bentuk cocok, ukuran di bawah 300 KB.
- Browser: 1280 px dan 375 px, terang dan gelap, tanpa geser samping; globe bisa diputar dengan keyboard.

## Risiko

- Database gratis tidak selalu tepat, dan VPN mengaburkan asal.
- Negara kecil sulit terlihat di peta; tabel menjadi rujukan.
- Lewat Cloudflare, lokasi dihitung dari IP pengunjung asli yang dicatat penanda lapisan. Bila pencatatan lapisan mati, yang terhitung adalah lokasi server Cloudflare; panel memberi tahu.
