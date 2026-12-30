# Cache file statis — rancangan

Tanggal: 2026-12-30

## Tujuan

Gateway menjawab sendiri permintaan file statis, sehingga beban backend dan
bandwidth berkurang. Syarat mutlak: isi milik satu pengunjung tidak boleh
sampai ke pengunjung lain.

Berhasil bila, pada domain yang diaktifkan:

- permintaan kedua atas file yang sama tidak sampai ke backend;
- halaman Cache menampilkan persentase hit dan byte yang dihemat;
- pemeriksaan keamanan di bagian "Pengujian" lulus semua.

## Keputusan

- Memakai cache bawaan HAProxy (2.8 dan 3.4). Tidak memakai Varnish atau Redis:
  cache HAProxy hanya bisa di RAM prosesnya sendiri.
- Hanya file statis. HTML tidak disimpan.
- Diatur per pool (backend), dan di dalam pool bisa dibatasi ke domain
  tertentu. Mati secara bawaan.
- Tiap pool punya memori cache sendiri.
- Tiap server punya cache sendiri.

## Halaman Cache (menu di bawah Situs)

Daftar pool mode HTTP, seperti halaman batas laju. Pengaturan per pool:

- sakelar **Cache**;
- **Jenis file**: kotak centang per ekstensi, dikelompokkan (lihat "Jenis file");
- **Domain**: kosong berarti semua domain di pool itu; bila diisi, hanya domain
  terpilih yang memakai cache;
- **"File statis sama untuk semua orang"**: mengabaikan cookie. Diberi
  peringatan: jangan aktifkan bila situs menyajikan file pribadi berdasarkan
  login cookie;
- **Ukuran** (bawaan 16 MB), **objek maksimal** (512 KB), **umur maksimal**
  (1 jam);
- sakelar **Kompresi gzip**, berlaku untuk seluruh pool (lihat "Kompresi").

Formulir menolak total ukuran semua pool di atas 512 MB dan objek maksimal yang
lebih dari setengah ukuran pool.

Angka per pool: persentase hit, byte dari cache, jumlah objek, memori terpakai.

Tombol **Kosongkan cache**: reload HAProxy. Mengosongkan semua pool di server
itu, dan dinyatakan begitu di halaman.

### Jenis file

| Kelompok | Ekstensi | Bawaan |
|---|---|---|
| CSS dan JavaScript | `.css .js .mjs .map` | tercentang |
| Gambar | `.png .jpg .jpeg .gif .webp .avif .svg .ico .bmp` | tercentang |
| Font | `.woff .woff2 .ttf .otf .eot` | tercentang |
| Video dan audio | `.mp4 .webm .mp3 .ogg .wav` | tidak |

Hanya ekstensi dari daftar ini (sama dengan `StaticExtensions`) yang bisa
dipilih. Video dan audio umumnya lebih besar dari objek maksimal.

### Lihat file di cache

Tiap pool punya tombol **Lihat file** yang membuka halaman daftar file.

- Kolom: domain, path, jenis, ukuran, jumlah hit, byte dihemat, terakhir
  dipakai.
- Cari berdasarkan path, saring per domain dan jenis file, urutkan per hit,
  ukuran, atau waktu. 50 baris per halaman.
- Tautan **Buka** membuka alamat file di tab baru.

Sumbernya log HAProxy dalam 24 jam terakhir, jadi ini file yang **sudah
disajikan** dari cache, bukan isi memori saat ini. `show cache` hanya memberi
hash, bukan alamat. File yang tersimpan tetapi belum pernah dipakai lagi tidak
muncul, dan file yang sudah kedaluwarsa masih bisa muncul. Halaman menyatakan
hal ini. Query string dibuang dari path karena bisa berisi token.

Pool HTTP dan HTTPS dari situs yang sama (`http_oms`, `https_oms`) adalah dua
pool dan diatur masing-masing.

Hak akses dan jejak audit mengikuti fitur lain yang mengubah konfigurasi.

## Konfigurasi

Ditulis sebagai blok bertanda `# haproxy-gui:cache`, lalu lewat jalur yang sama
dengan fitur lain: validasi, simpan draf, terapkan, rollback bila gagal.

Bagian tingkat atas, satu untuk setiap pool yang aktif (contoh `https_oms`):

```
# haproxy-gui:cache begin
cache gui_https_oms
    total-max-size 16
    max-object-size 524288
    max-age 3600
    process-vary on
# haproxy-gui:cache end
```

Di **akhir backend pool itu** (bukan frontend):

```
# haproxy-gui:cache begin
filter cache gui_https_oms
acl gc_host      hdr(host),lower,field(1,:) -m str <domain terpilih>
acl gc_static    path_end -i <ekstensi terpilih>
acl gc_get       method GET
acl gc_auth      req.hdr(Authorization) -m found
acl gc_cookie    req.hdr(Cookie) -m found
http-request set-var(txn.gc) bool(true) if gc_host gc_static gc_get !gc_auth !gc_cookie
http-request cache-use gui_https_oms if { var(txn.gc) -m bool }
http-response set-header Cache-Control "public, max-age=3600" if { var(txn.gc) -m bool } { status 200 } !{ res.hdr(Cache-Control) -m found } !{ res.hdr(Set-Cookie) -m found }
http-response cache-store gui_https_oms if { var(txn.gc) -m bool } !{ res.hdr(Set-Cookie) -m found } !{ res.hdr(Cache-Control) -m sub -i private no-store no-cache }
# haproxy-gui:cache end
```

Aturan yang tidak boleh dilanggar:

- Hanya respons bertipe statis yang disimpan (CSS, JavaScript, gambar, font,
  video, audio). Akhiran alamat saja bukan bukti: `/akun/x.css` bisa dijawab
  halaman pribadi. JSON dan HTML tidak pernah disimpan.
- Permintaan dengan `Authorization`, `X-Api-Key`, `X-Auth-Token`, atau
  `X-Access-Token` tidak memakai cache.
- Cookie sticky yang disisipkan HAProxy sendiri tidak dihitung bila ia
  satu-satunya cookie.
- Blok yang penanda akhirnya hilang atau berisi baris tulisan tangan tidak
  ditulis ulang; GUI menolak dan menjelaskan alasannya.
- Menghapus pool menghapus blok dan bagian `cache`-nya lebih dulu.

- Blok berada di backend dan paling akhir. `cache-use` di frontend akan
  menjawab sebelum aturan blokir di backend dijalankan. Aturan batas laju
  disisipkan di awal backend, jadi tetap mendahului.
- Tanpa pilihan domain, `gc_host` tidak ditulis. Dengan "File statis sama untuk
  semua orang", `!gc_cookie` tidak ditulis.
- Ekstensi yang tidak ada di `StaticExtensions` ditolak. Cache aktif tanpa satu
  pun ekstensi ditolak.
- Nama domain divalidasi dengan `ValidDomain` sebelum masuk konfigurasi.
- Mematikan cache di sebuah pool menghapus blok dan bagian `cache` pool itu.

`Cache-Control` dari backend tetap dihormati. Nilai yang lebih pendek dari
umur maksimal yang berlaku.

## Kompresi

Diatur per pool. `compression` tidak bisa dibatasi per domain, jadi berlaku
untuk semua domain di pool itu, walau cache dibatasi ke sebagian domain. Bila
aktif, blok backend mendapat, setelah `filter cache`:

```
filter compression
compression algo gzip
compression type text/css text/javascript application/javascript image/svg+xml
```

Kompresi bisa aktif tanpa cache; blok hanya berisi tiga baris itu.

HTML sengaja tidak dikompresi oleh gateway (menghindari serangan BREACH).
Bawaannya mati. Beban CPU diukur di server 2 sebelum dipakai di server 1.

## Statistik

- Hit dan byte per pool dihitung dari log HAProxy: permintaan yang dijawab
  cache tercatat dengan nama server `<CACHE>`.
- Jumlah objek dan memori dari perintah `show cache` di soket runtime.

Nama `<CACHE>` di log belum dipastikan dari dokumentasi. Tugas pertama rencana
implementasi memeriksanya di HAProxy asli. Bila berbeda, hit ditandai lewat
variabel log dengan `res.cache_hit`.

## Pengujian

Unit (Go):

- blok yang dihasilkan tanpa pilihan domain, dengan satu, dan dengan banyak domain;
- mengubah satu pool tidak menyentuh pool lain;
- ekstensi di luar daftar dan pilihan kosong ditolak;
- daftar file: hit dijumlah per domain dan path, query string dibuang;
- daftar file: cari, saring, urutkan, dan halaman; path dari log ditampilkan
  sebagai teks, tidak dijalankan sebagai HTML;
- menerapkan dua kali tidak menggandakan blok; mematikan mengembalikan
  konfigurasi asal;
- backend mode TCP tidak disentuh;
- blok selalu setelah aturan batas laju;
- nama domain tidak sah ditolak.

Di server 2, sebelum server 1:

- `haproxy -c` lulus di 2.8 dan 3.4;
- permintaan kedua tidak muncul di log backend;
- ekstensi yang tidak dicentang tetap diteruskan ke backend;
- domain di luar pilihan tidak memakai cache;
- dua domain dengan nama file sama mendapat isi masing-masing;
- respons dengan `Set-Cookie` tidak disimpan;
- permintaan dengan `Cookie` atau `Authorization` tidak memakai cache;
- alamat yang diblokir tetap ditolak untuk file yang sudah tersimpan;
- WAF (`filter spoe`) tetap berjalan bersama `filter cache`.

## Di luar versi pertama

Hapus per URL, cache halaman HTML, kosongkan cache di dua server sekaligus,
kompresi per domain, ukuran atau umur berbeda per domain dalam satu pool.

## Risiko

- Setelah aplikasi diperbarui, file lama bisa tersaji sampai umur maksimal,
  juga di browser pengunjung.
- Memori tiap pool dipesan penuh sejak HAProxy mulai. Server 1 memiliki RAM
  3,7 GB; total dibatasi 512 MB di formulir.
