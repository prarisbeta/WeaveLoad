# VPN akses admin (WireGuard) — desain

Tanggal: 2026-12-30. Status: menunggu tinjauan.

## Tujuan

Admin mengelola kedua gateway hanya lewat VPN. Setelah itu GUI (port 9443) dan
SSH (port 2212) bisa ditutup dari internet, sehingga pemindaian dan tebakan
kata sandi tidak lagi sampai ke keduanya.

Berhasil bila: admin menambah perangkatnya dari GUI, tersambung, membuka GUI dan
SSH lewat alamat VPN, dan setelah penguncian kedua port itu tidak menjawab dari
internet.

## Di luar lingkup

- VPN untuk karyawan atau pelanggan di luar admin gateway.
- Menghubungkan server 1, server 2, dan jaringan backend.
- Mengalirkan internet perangkat admin lewat VPN.

## Susunan

Satu VPN di tiap server, berdiri sendiri. Admin memasang dua profil.

| | Server 1 | Server 2 |
|---|---|---|
| Jaringan VPN | `10.77.1.0/24` | `10.77.2.0/24` |
| Alamat server | `10.77.1.1` | `10.77.2.1` |
| Port | UDP 51820 | UDP 51820 |

Server 1 berkernel 3.10 tanpa modul WireGuard, jadi kedua server memakai
`wireguard-go` (WireGuard di ruang pengguna). Kernel tidak diubah dan tidak perlu
reboot.

## Komponen

1. **`konsolgw-vpnd`** (baru, ikut dalam rilis). Menanam `wireguard-go`: membuat
   antarmuka TUN `wg0`, memasang kunci server dan daftar perangkat, dan memberi
   status (waktu jabat tangan terakhir, byte masuk dan keluar). Berjalan sebagai
   layanan systemd tersendiri dengan hak root. Terpisah dari GUI supaya restart
   atau pembaruan GUI tidak memutus VPN.
2. **`haproxy-gui-vpn`** (helper root lewat `sudoers`, pola yang sama dengan
   helper sertifikat). Sub-perintah tetap: `add <nama> <kunci-publik>`,
   `remove <nama>`, `status`, `lock`, `confirm`, `unlock`. Nama dan kunci publik
   diperiksa ketat di helper, bukan hanya di GUI.
3. **Halaman VPN** di GUI (kelompok Sistem). Hanya peran dengan `manage_users`
   (Super Admin, Platform Admin).

Kunci server dan daftar perangkat disimpan di `/etc/haproxy-gui/vpn/`, hanya
terbaca root, dan ikut dalam snapshot sebelum pembaruan.

## Alur tambah perangkat

1. Admin mengisi nama perangkat.
2. GUI membuat pasangan kunci perangkat, mengirim **kunci publik** saja ke
   helper, dan helper memberi alamat kosong berikutnya.
3. GUI menampilkan file `.conf` dan kode QR **sekali**. Kunci privat tidak
   disimpan dan tidak dicatat di log atau Jejak Audit. Halaman dikirim dengan
   `Cache-Control: no-store`.
4. Isi profil: `AllowedIPs` hanya alamat server VPN (`/32`), tanpa DNS.

Perangkat yang kuncinya hilang dicabut lalu ditambahkan lagi.

## Daftar dan cabut

Tabel: nama, alamat VPN, jabat tangan terakhir, byte, dibuat oleh, dibuat pada,
tombol Cabut. Cabut berlaku seketika tanpa restart. Tambah dan cabut tercatat di
Jejak Audit.

## Batas jaringan

VPN hanya menuju server itu sendiri. Trafik dari `wg0` yang hendak diteruskan ke
jaringan lain ditolak firewall, juga bila penerusan IP di host sudah aktif.

## Penguncian (tahap kedua)

Penguncian membatasi port 9443 dan 2212 ke jaringan VPN. Ini satu-satunya bagian
yang bisa membuat admin terkunci di luar.

- Tombol **Kunci** hanya aktif bila permintaan yang membuka halaman datang dari
  jaringan VPN.
- Alamat server pasangan tetap diizinkan di 9443, karena node Fleet mengirim
  laporan ke hub lewat port itu. Daftar pengecualian ditampilkan sebelum Kunci.
- Setelah Kunci, admin harus menekan **Konfirmasi** dari jaringan VPN dalam 120
  detik. Tanpa itu pewaktu (`systemd-run`) mengembalikan aturan semula.
- Aturan yang sudah dikonfirmasi bertahan setelah reboot. Bila `konsolgw-vpnd`
  gagal hidup saat boot, penguncian tidak dipasang.
- Pemulihan darurat dari konsol penyedia server: `haproxy-gui-vpn unlock`.
  Halaman meminta centang bahwa admin punya akses konsol itu.

## Galat

| Keadaan | Perilaku |
|---|---|
| `/dev/net/tun` tidak ada | Pemasangan berhenti dengan pesan, tidak ada yang diubah |
| `konsolgw-vpnd` mati | Halaman menampilkan "VPN tidak berjalan"; tambah dan cabut ditolak |
| UDP 51820 tertutup firewall penyedia | Perangkat tidak pernah jabat tangan; halaman menunjukkan petunjuknya |
| Nama ganda atau kunci tidak sah | Ditolak helper, daftar tidak berubah |
| Jaringan penuh (253 perangkat) | Ditolak dengan pesan |

## Pengujian

- Unit: validasi helper, pemberian alamat, pembuatan profil, hak akses rute,
  kunci privat tidak muncul di log dan audit.
- Terpadu (Docker dengan `NET_ADMIN` dan `/dev/net/tun`): `konsolgw-vpnd` dan
  klien WireGuard jabat tangan, lalu perangkat yang dicabut tidak bisa lagi.
- Di server, berurutan: server 2 dulu; tambah satu perangkat; sambung; buka GUI
  dan SSH lewat `10.77.2.1`; baru uji Kunci, biarkan sekali sampai batal
  otomatis, lalu Kunci dan Konfirmasi. Server 1 setelah semuanya lulus.

## Tahapan

1. VPN dan pengelolaan perangkat. Tidak ada port yang ditutup.
2. Penguncian.

## Perlu dipastikan sebelum rencana

- `/dev/net/tun` tersedia di kedua server.
- UDP 51820 tidak diblokir jaringan di depan server.
- Pustaka QR untuk Go (satu dependensi baru, ditentukan di rencana).
