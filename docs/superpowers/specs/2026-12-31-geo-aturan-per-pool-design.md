# Aturan negara dan jaringan per pool

Tanggal: 2026-12-31. Halaman: `/security/geo`.

## Tujuan

Admin memasang beberapa aturan negara/ASN yang berjalan bersamaan, misalnya
"tolak Finlandia di `http_oms`" dan "catat Rusia di semua pool", lalu dapat
mengubah atau menghapusnya kemudian.

Berhasil jika:

- blokir dan catat aktif pada saat yang sama;
- satu aturan bisa berlaku di semua pool atau di beberapa pool pilihan;
- aturan bisa ditambah, diubah, dan dihapus satu per satu;
- aturan yang aktif sekarang tidak berubah perilakunya setelah pembaruan.

## Model aturan

| Bidang | Isi |
|---|---|
| `id` | angka, tidak dipakai ulang |
| `action` | `deny` (403) atau `log` |
| `match` | `list` (negara dan ASN terpilih) atau `rest` (semua selain yang ditolak) |
| `countries`, `asns` | diisi hanya jika `match = list` |
| `pools` | kosong berarti semua pool; selain itu daftar nama pool |

`match = rest` hanya berlaku untuk `action = log`. "Tolak semua negara selain
daftar" tidak termasuk: satu salah pilih akan menutup semua layanan.

Paling banyak 20 aturan. Batas 1.000.000 rentang IP berlaku untuk jumlah
seluruh aturan.

## Konfigurasi HAProxy

- Aturan "semua pool" tetap di frontend publik, seperti sekarang.
- Aturan untuk pool tertentu ditulis di `backend` pool itu.
- Setiap bagian dipagari `# haproxy-gui:geo begin` dan `end`. Pembaruan
  membuang semua pagar lalu menulis ulang.
- Tiap aturan `list` punya berkas sendiri: `/etc/haproxy/maps/geo_<id>.lst`.
- Di `backend`, blok diletakkan sebelum `http-request`, `http-response`,
  `filter`, atau `server` pertama. Ini wajib: blok yang jatuh setelah
  `cache-use` akan dilewati oleh jawaban dari cache.
- Pengecualian yang ada tetap: allowlist, ACME, dan alamat asli di balik
  Cloudflare (`CF-Connecting-IP`).
- Urutan dalam satu bagian: catat `rest`, catat `list`, lalu tolak. Karena
  penolakan menandai lapisan tepat sebelum `deny`, **tolak menang** atas catat.
- Pool `mode tcp` dan backend GUI tidak pernah diberi aturan.

## Pool yang hilang

Aturan yang menyebut pool yang sudah dihapus atau diganti nama menampilkan
peringatan dan dilewati untuk pool itu. Aturan yang kehilangan semua pool-nya
menjadi tidak aktif. Ia **tidak** berubah menjadi "semua pool".

## Pengaman

- Menyimpan aturan `deny` yang memuat IP admin ditolak (kecuali IP itu ada di
  allowlist), untuk pool mana pun.
- Gagal menulis berkas atau gagal `haproxy -c` mengembalikan daftar dan
  konfigurasi lama.
- Penyusunan ulang harian memproses semua aturan. Jika satu gagal, semua
  daftar lama dipakai dan galatnya ditampilkan.

## Pindahan dari pengaturan lama

`geo_block` yang berisi satu pilihan dibaca sebagai satu aturan "semua pool"
dengan mode yang sama (`off` berarti tanpa aturan). `geo_block.lst` tetap
dipakai sampai admin pertama kali menyimpan.

## Halaman

- Daftar aturan: aksi, negara/ASN, cakupan pool, jumlah rentang, tombol Ubah
  dan Hapus. Status "diterapkan" dibaca dari konfigurasi aktif.
- Formulir tambah/ubah: aksi, negara (kotak cari dengan daftar centang, bukan
  `select multiple`), ASN, cakupan (semua pool atau centang pool).
- Hapus meminta konfirmasi. Tiap simpan memuat ulang HAProxy.
- Hanya peran yang boleh mengubah konfigurasi yang melihat formulir.
- Audit mencatat tambah, ubah, hapus, beserta isi aturan.

## Di luar cakupan

Aturan per domain, jadwal berlaku, tolak semua kecuali daftar, dan jawaban
selain 403.

## Risiko

Aturan `rest` menandai hampir setiap permintaan sebagai "dicatat". Tabel
kejadian di database akan tumbuh jauh lebih cepat. Halaman menampilkan
peringatan ini saat opsi itu dipilih.

## Pengujian

- Pembuat konfigurasi: semua pool, beberapa pool, `cache-use`, `mode tcp`,
  CRLF, hapus aturan terakhir mengembalikan konfigurasi asal.
- `haproxy -c` atas hasilnya, pada HAProxy 2.8 dan 3.4.
- Uji langsung: IP dari negara yang ditolak mendapat 403 di pool terpilih dan
  200 di pool lain, termasuk untuk jawaban yang tersimpan di cache.
- Pindahan dari pengaturan lama, penolakan blokir diri sendiri, dan pool yang
  hilang.
