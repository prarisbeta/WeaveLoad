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
- Mati secara bawaan, diaktifkan per domain.
- Tiap server punya cache sendiri.

## Halaman Cache (menu di bawah Situs)

- Daftar domain: sakelar **Cache** dan pilihan **"File statis sama untuk semua
  orang"**. Pilihan kedua mengabaikan cookie, dan diberi peringatan: jangan
  aktifkan bila situs menyajikan file pribadi berdasarkan login cookie.
- Pengaturan bersama: ukuran total (bawaan 64 MB), objek maksimal (512 KB),
  umur maksimal (1 jam). Formulir menolak ukuran total di luar 1–512 MB dan
  objek maksimal yang lebih dari setengah ukuran total.
- Sakelar **Kompresi gzip**, berlaku untuk semua situs (lihat "Kompresi").
- Angka per domain: persentase hit dan byte dari cache. Angka bersama: jumlah
  objek tersimpan dan memori terpakai.
- Tombol **Kosongkan cache**: reload HAProxy. Mengosongkan semua domain di
  server itu, dan dinyatakan begitu di halaman.

Hak akses dan jejak audit mengikuti fitur lain yang mengubah konfigurasi.

## Konfigurasi

Ditulis sebagai blok bertanda `# haproxy-gui:cache`, lalu lewat jalur yang sama
dengan fitur lain: validasi, simpan draf, terapkan, rollback bila gagal.

Bagian tingkat atas:

```
# haproxy-gui:cache begin
cache gui_static
    total-max-size 64
    max-object-size 524288
    max-age 3600
    process-vary on
# haproxy-gui:cache end
```

Di **akhir setiap backend mode HTTP** (bukan frontend):

```
# haproxy-gui:cache begin
filter cache gui_static
acl gc_host      hdr(host),lower,field(1,:) -m str <domain aktif>
acl gc_shared    hdr(host),lower,field(1,:) -m str <domain yang mengabaikan cookie>
acl gc_static    path_end -i <StaticExtensions>
acl gc_get       method GET
acl gc_auth      req.hdr(Authorization) -m found
acl gc_cookie    req.hdr(Cookie) -m found
http-request set-var(txn.gc) bool(true) if gc_host gc_static gc_get !gc_auth !gc_cookie
http-request set-var(txn.gc) bool(true) if gc_shared gc_static gc_get !gc_auth
http-request cache-use gui_static if { var(txn.gc) -m bool }
http-response set-header Cache-Control "public, max-age=3600" if { var(txn.gc) -m bool } { status 200 } !{ res.hdr(Cache-Control) -m found } !{ res.hdr(Set-Cookie) -m found }
http-response cache-store gui_static if { var(txn.gc) -m bool } !{ res.hdr(Set-Cookie) -m found } !{ res.hdr(Cache-Control) -m sub -i private no-store no-cache }
# haproxy-gui:cache end
```

Aturan yang tidak boleh dilanggar:

- Blok berada di backend dan paling akhir. `cache-use` di frontend akan
  menjawab sebelum aturan blokir di backend dijalankan. Aturan batas laju
  disisipkan di awal backend, jadi tetap mendahului.
- `acl` domain yang kosong tidak ditulis, beserta baris yang memakainya.
- Nama domain divalidasi dengan `ValidDomain` sebelum masuk konfigurasi.
- Menonaktifkan domain terakhir menghapus semua blok cache.
- Pool baru yang dibuat setelah cache aktif mendapat blok saat pengaturan
  cache diterapkan berikutnya. Halaman menampilkan pool yang belum punya blok.

`Cache-Control` dari backend tetap dihormati. Nilai yang lebih pendek dari
umur maksimal yang berlaku.

## Kompresi

`compression` tidak bisa dibatasi per domain di satu backend, jadi sakelarnya
satu untuk semua situs. Bila aktif, blok backend mendapat, setelah
`filter cache`:

```
filter compression
compression algo gzip
compression type text/css text/javascript application/javascript image/svg+xml
```

HTML sengaja tidak dikompresi oleh gateway (menghindari serangan BREACH).
Bawaannya mati. Beban CPU diukur di server 2 sebelum dipakai di server 1.

## Statistik

- Hit dan byte per domain dihitung dari log HAProxy: permintaan yang dijawab
  cache tercatat dengan nama server `<CACHE>`.
- Jumlah objek dan memori dari perintah `show cache` di soket runtime.

Nama `<CACHE>` di log belum dipastikan dari dokumentasi. Tugas pertama rencana
implementasi memeriksanya di HAProxy asli. Bila berbeda, hit ditandai lewat
variabel log dengan `res.cache_hit`.

## Pengujian

Unit (Go):

- blok yang dihasilkan untuk nol, satu, dan banyak domain;
- menerapkan dua kali tidak menggandakan blok; mematikan mengembalikan
  konfigurasi asal;
- backend mode TCP tidak disentuh;
- blok selalu setelah aturan batas laju;
- nama domain tidak sah ditolak.

Di server 2, sebelum server 1:

- `haproxy -c` lulus di 2.8 dan 3.4;
- permintaan kedua tidak muncul di log backend;
- dua domain dengan nama file sama mendapat isi masing-masing;
- respons dengan `Set-Cookie` tidak disimpan;
- permintaan dengan `Cookie` atau `Authorization` tidak memakai cache;
- alamat yang diblokir tetap ditolak untuk file yang sudah tersimpan;
- WAF (`filter spoe`) tetap berjalan bersama `filter cache`.

## Di luar versi pertama

Hapus per URL, cache halaman HTML, kosongkan cache di dua server sekaligus,
kompresi per domain.

## Risiko

- Setelah aplikasi diperbarui, file lama bisa tersaji sampai umur maksimal,
  juga di browser pengunjung.
- Domain yang sama di HTTP dan HTTPS bisa berbagi entri cache. Keduanya
  diasumsikan menyajikan file yang sama.
- Server 1 memiliki RAM 3,7 GB; ukuran total dibatasi 512 MB di formulir.
