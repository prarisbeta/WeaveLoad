# Tahap 4: blokir negara dan jaringan

Lanjutan dari [kerangka baru](2026-12-28-gui-kerangka-baru-design.md). Urutan yang dipilih: Tahap 4, lalu 3, lalu 5.

## Tujuan

Admin memilih negara dan nomor jaringan (ASN) yang tidak boleh masuk. HAProxy menolaknya dengan 403. Sebelum menolak, admin bisa melihat dampaknya lewat mode catat.

Berhasil bila:
- permintaan dari rentang yang dipilih ditolak (mode Tolak) atau tercatat (mode Catat), dan terlihat di lapisan "Negara dan jaringan";
- permintaan lain tidak berubah;
- admin tidak bisa mengunci dirinya sendiri lewat halaman ini.

Di luar cakupan: mode "hanya negara ini boleh masuk", pengaturan per domain, dan blokir di firewall OS.

## Halaman

`GET /security/geo`, menu Keamanan, judul "Blokir negara & jaringan".

- Pilihan mode: Mati (bawaan), Hanya catat, Tolak.
- Daftar negara berupa kode ISO dua huruf, dipilih dari daftar nama negara.
- Daftar ASN, satu per baris (`AS64500` atau `64500`).
- Ringkasan: jumlah rentang IP yang dihasilkan, tanggal database, dan waktu penyusunan terakhir.
- Melihat butuh `view_security`. Menyimpan butuh `manage_config` dan CSRF.

## Data

- Sumber: database DB-IP Lite atau GeoLite2 yang sudah dibaca `internal/geoip`. Tidak ada unduhan baru.
- Pilihan disimpan di SQLite.
- GUI menyusun `/etc/haproxy/maps/geo_block.lst`, satu CIDR per baris, IPv4 dan IPv6, dari gabungan negara dan ASN.
- File ditulis lengkap ke berkas sementara di folder yang sama, lalu diganti nama, supaya HAProxy tidak pernah membaca separuh isi.
- Batas 1.000.000 rentang (semula 200.000, terlampaui di server 2). Diukur di HAProxy 2.8 dan 3.4: memori naik sekitar 200 MB, `haproxy -c` 2-4 detik. Lebih dari itu, simpan ditolak dan file lama tetap.
- Rentang privat dan loopback tidak pernah masuk.
- Setelah database diperbarui, file disusun ulang. Bila isinya berubah, HAProxy dimuat ulang lewat jalur apply.

## Aturan HAProxy

Blok berpagar `haproxy-gui:geo` di tiap frontend publik (`BlocklistFrontends`), setelah blok blocklist dan sebelum `use_backend`. GUI :9443 tidak disentuh.

- Mode Tolak: `http-request deny deny_status 403` bila IP pengunjung ada di `geo_block.lst` dan tidak ada di `allowlist_ip.lst`.
- Mode Catat: hanya memberi penanda lapisan `geolog`. Permintaan diteruskan.
- Untuk sumber Cloudflare, yang dicocokkan adalah `CF-Connecting-IP`, bukan `src`. Untuk sumber lain, `src`; header diabaikan.
- Mode Mati: blok dicabut, config kembali seperti sebelum dipasang.

Penanda lapisan memakai cara Tahap 2: `geo` (ditolak) dan `geolog` (dicatat). Keduanya muncul di Ringkasan, Serangan, filter lapisan, dan CSV. Bila pencatatan lapisan mati, penolakan tetap jalan; halaman memberi tahu bahwa angkanya tidak tercatat.

## Pengaman

- Mode Tolak ditolak GUI bila IP admin yang menyimpan masuk daftar dan tidak ada di allowlist. Pesannya menyebut IP itu dan negaranya.
- GeoIP belum aktif: form dinonaktifkan dengan petunjuk `KONSOLGW_GEOIP=dbip`.
- Database tidak bisa dibaca saat penyusunan ulang: file lama dipertahankan, galat dicatat di log dan ditampilkan di halaman.
- Perubahan config lewat jalur apply yang ada (`haproxy -c`, cadangan, reload). Gagal apply berarti tidak ada perubahan.
- Setiap simpan tercatat di jejak audit: mode, negara, ASN, jumlah rentang.

## Pemasangan

`deploy/install.sh` dan `deploy/apply-release.sh` membuat `geo_block.lst` (`root:haproxy`, 664) bila belum ada.

## Uji

- Unit: penyusunan CIDR dari database uji, batas 200.000, rentang privat, sisip dan cabut blok (idempoten, CRLF, frontend `mode tcp` dilewati), penolakan karena IP sendiri, izin tiap route.
- `haproxy -c` pada `tuning/haproxy.cfg` bertanda, HAProxy 2.8 dan 3.4.
- Uji jalan di container: IP dalam daftar mendapat 403, IP allowlist 200, mode Catat 200 dengan `gui=geolog`, header `CF-Connecting-IP` palsu dari sumber biasa diabaikan.
- Waktu menyusun daftar untuk tiga negara besar, diukur dan dicatat.

## Risiko

- Database gratis tidak selalu tepat; sebagian pengunjung sah bisa terkena. Mode Catat ada untuk melihat ini lebih dulu.
- Daftar besar menambah memori dan waktu reload HAProxy.
- VPN dan proxy melewati blokir negara.
