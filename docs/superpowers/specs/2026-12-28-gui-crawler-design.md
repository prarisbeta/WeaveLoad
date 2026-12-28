# Atur bot: crawler AI dan mesin pencari (Tahap 5): rancangan

Tanggal: 28 Desember 2026. Status: menunggu tinjauan.
Induk: `2026-12-28-gui-kerangka-baru-design.md`.

## Tujuan

Operator melihat crawler AI dan mesin pencari yang datang, lalu memilih per bot: Izinkan, Catat, atau Tolak.

Berhasil bila:

1. Tanpa pilihan operator, `haproxy.cfg` tidak berubah dan trafik tidak tersentuh.
2. Bot yang disetel Tolak menerima 403; bot yang disetel Catat tetap dilayani dan tertanda di log.
3. Perubahan yang ditolak `haproxy -c` atau gagal reload dikembalikan.

## Halaman

"Bot" di `/security/bots`, grup Keamanan. Melihat: `view_security`. Mengubah: `manage_config`.

Tabel per bot: nama, teks `User-Agent` yang dicocokkan, jumlah permintaan 24 jam dan 7 hari, tindakan (Izinkan, Catat, Tolak). Satu tombol menyimpan semua pilihan.

Daftar bot: 14 crawler AI yang sudah ada di `internal/security/crawler`, ditambah Googlebot dan Bingbot (keduanya dengan domain verifikasi DNS resmi, sehingga ikut diperiksa oleh deteksi bot palsu).

## Aturan HAProxy

Pola yang sama dengan blokir negara (`2026-12-28-gui-blokir-geo-design.md`):

- Satu blok bertanda di setiap frontend publik, dikelola GUI, idempoten.
- Dua file daftar di `/etc/haproxy/maps/`: `bot_deny.lst` dan `bot_log.lst`, berisi potongan `User-Agent` yang dicocokkan tanpa membedakan huruf besar. `install.sh` dan `apply-release.sh` membuatnya kosong.
- Bila semua bot disetel Izinkan, blok dicabut.
- Dikecualikan: IP di daftar izin dan jalur `/.well-known/acme-challenge/`.
- Tolak menjawab 403 dengan tanda lapisan `bot`; Catat memberi tanda `botlog`, hanya bila tanda lapisan aktif.
- Diterapkan lewat jalur yang sama: staging, `haproxy -c`, reload, kembalikan bila gagal. Setiap perubahan masuk jejak audit.

Diagram lapisan (Ringkasan, Serangan) menampilkan lapisan `bot` seperti lapisan lain.

## Angka per bot

Dari rekap per jam: dimensi baru `bot`, diisi pengumpul bila `User-Agent` baris log cocok dengan salah satu bot. Tersimpan 7 hari seperti dimensi lain.

`User-Agent` hanya ada di log bila perekaman header di HAProxy sudah dipasang. Bila belum, kolom angka diganti keterangan itu; pilihan tindakan tetap berfungsi.

## Pengaman

- Menyetel Googlebot atau Bingbot ke Tolak meminta konfirmasi: situs bisa hilang dari hasil pencarian.
- Halaman menyebut bahwa `User-Agent` mudah dipalsukan; aturan ini hanya menahan bot yang mengaku jujur.
- Bot palsu tetap lewat alur yang ada (terdeteksi, diusulkan blokir). HAProxy tidak memverifikasi IP crawler.

## Keadaan khusus

- Belum ada permintaan bot: angka 0.
- Rekap tidak bisa dibaca: angka diganti pesan galat, pilihan tetap tampil.
- Tanda lapisan mati: halaman mengatakan bahwa bot yang ditolak atau dicatat tidak terhitung per lapisan.

## Di luar cakupan

Tantangan browser (Tahap 6), penolakan scanner berdasarkan perilaku, bot buatan sendiri yang ditambah operator, aturan per domain, analisis AI atas trafik bot.

## Tes

Blok HAProxy (sisip sekali, semua frontend publik, bukan GUI atau stats, cabut bila kosong, pengecualian), `haproxy -c` pada 2.8 dan 3.4, pencocokan bot di pengumpul, halaman dan hak akses, penyimpanan yang gagal mengembalikan file lama, tanpa atribut `style`.
