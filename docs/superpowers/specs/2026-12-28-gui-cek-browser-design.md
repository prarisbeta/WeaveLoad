# Cek browser (Tahap 6): mode darurat

## Tujuan

Saat sebuah domain diserang, operator dapat mewajibkan pengunjung lolos cek singkat di browser sebelum permintaannya diteruskan ke backend. Skrip dan bot yang tidak menjalankan JavaScript tertahan di HAProxy.

Fitur ini mati secara bawaan. Operator menyalakannya per domain, lalu mematikannya lagi.

## Pendekatan

Aturan HAProxy murni. HAProxy menyajikan halaman cek dan memeriksa jawabannya sendiri. Tidak ada layanan baru, Lua, atau ketergantungan pada GUI saat permintaan diproses.

Ditolak: verifikator di GUI (situs ikut terganggu kalau GUI mati) dan skrip Lua (butuh HAProxy dengan Lua di setiap server).

## Mode per domain

| Mode | Perilaku |
|---|---|
| Mati (bawaan) | Tidak ada aturan yang berlaku untuk domain itu |
| Catat | Permintaan yang akan dicek hanya ditandai, lalu diteruskan |
| Cek | Permintaan tanpa jawaban yang benar mendapat halaman cek |

Domain dicocokkan persis dengan header `Host` (huruf kecil, tanpa port).

## Cara kerja cek

1. HAProxy menghitung `benih = sha256(rahasia, IP pengunjung, domain, nomor hari)`.
2. Permintaan tanpa jawaban yang benar mendapat halaman HTML berisi benih (status 403, `Cache-Control: no-store`).
3. JavaScript di halaman mencari angka `n` sehingga `sha256(benih.n)` diawali empat nol heksadesimal, menyimpannya di cookie `gui_pow` (`Secure`, `SameSite=Lax`, `Path=/`), lalu memuat ulang halaman.
4. HAProxy menghitung ulang benih dan memeriksa cookie. Kalau benar, permintaan diteruskan.

- IP pengunjung adalah `src`, atau `CF-Connecting-IP` bila sambungan datang dari rentang Cloudflare.
- Jawaban berlaku sampai nomor hari berganti (00.00 UTC) atau IP pengunjung berubah.
- Rahasia dibuat acak saat fitur pertama kali dinyalakan dan dipertahankan selama ada domain yang Catat atau Cek. Rahasia tersimpan di `haproxy.cfg`, sehingga siapa pun yang boleh membaca config dapat melihatnya.
- Permintaan HTTP biasa ke domain dalam mode Cek dialihkan ke HTTPS lebih dulu, karena browser hanya menyediakan fungsi hash di HTTPS.
- Halaman menampilkan pesan bila JavaScript mati atau cookie ditolak, dan tidak memuat ulang terus-menerus.

## Pengecualian

- IP di daftar izin.
- Jalur `/.well-known/acme-challenge/`.
- Googlebot dan Bingbot, dikenali dari User-Agent.
- Awalan jalur yang didaftarkan operator (API, webhook, callback).

Semua metode tanpa jawaban yang benar kena cek, termasuk POST. Meloloskan POST akan membuka jalan pintas.

## Urutan dengan lapisan lain

Daftar blokir, blokir negara/jaringan, dan aturan bot berjalan lebih dulu. IP atau bot yang ditolak di sana tidak pernah melihat halaman cek.

## Antarmuka

Halaman baru `/security/challenge`, di menu dekat "Bot dan AI".

- Daftar domain (diambil dari map host yang ada) dengan pilihan Mati, Catat, Cek.
- Kotak teks awalan jalur yang dikecualikan, satu per baris. Setiap baris harus diawali `/` dan tanpa spasi.
- Jumlah permintaan yang dicek dalam 24 jam per domain.
- Peringatan bila ada frontend publik tanpa aturan padahal ada domain yang Catat atau Cek.
- Melihat butuh `view_security`. Menyimpan butuh `manage_config` dan token CSRF. Menyalakan mode Cek meminta konfirmasi.

Ringkasan menampilkan lapisan "Cek browser" sebagai Belum aktif, Mencatat, atau Aktif.

## Penandaan dan data

- Mode Cek: permintaan yang mendapat halaman ditandai `challenge` dan dihitung sebagai ditolak.
- Mode Catat: permintaan yang akan dicek ditandai `challengelog` dan dihitung sebagai dicatat.
- Pengunjung biasa yang belum lolos ikut terhitung sekali sebelum lolos. Halaman menyebutkan hal ini.

## Penerapan

Blok berpagar `# haproxy-gui:challenge` di setiap frontend HTTP publik, ditulis dengan cara yang sama seperti blok geo dan crawler. Daftar domain dan jalur disimpan di berkas map. Simpan memakai jalur apply yang ada: validasi `haproxy -c`, reload, dan pemulihan berkas lama bila gagal.

`install.sh` dan `apply-release.sh` membuat berkas daftar kosong dan halaman cek.

## Batasan

- Browser otomatis (headless) dapat lolos.
- Googlebot dan Bingbot dapat dipalsukan lewat User-Agent.
- API atau webhook yang tidak didaftarkan akan tertolak saat mode Cek.
- Tingkat kesulitan tetap (empat nol). Tidak ada pengaturannya.

## Pengujian

- Unit: penulisan blok aturan (idempoten, frontend TCP dilewati, rahasia dipertahankan), pembacaan mode, validasi domain dan jalur, izin rute.
- HAProxy nyata 2.8 dan 3.4: tanpa cookie mendapat halaman, cookie benar diteruskan, cookie salah atau dari IP lain ditolak, pengecualian lolos, domain lain tidak terpengaruh.
- Browser: halaman menyelesaikan hitungan dan memuat ulang.

## Di luar cakupan

CAPTCHA, penyalaan otomatis saat lonjakan trafik, pengaturan tingkat kesulitan, dan cek selektif berdasarkan skor.
