# Halaman login Cacti baru (Wimax Monitoring)

Pengganti tampilan `auth_login.php` bawaan Cacti (tabel HTML 4.01, Verdana 12px) dengan halaman modern: kartu tengah, label jelas, tombol tampilkan password, peringatan Caps Lock, status memproses, galat yang diumumkan pembaca layar, mode terang dan gelap otomatis, dan dua bahasa (Indonesia/Inggris mengikuti bahasa browser, dengan pilihan ID/EN). Semuanya mandiri: tanpa font, gambar, atau skrip dari luar.

Logika login Cacti tidak diubah: form POST ke skrip yang sama, field `login_username` dan `login_password`, input tersembunyi `action=login`, pilihan realm, dan hook plugin (`login_before`, `login_after`) tetap ada.

## Isi folder

| Berkas | Fungsi |
|---|---|
| `login_view.php` | **Sumber.** Hanya bagian tampilan (dari `<!DOCTYPE` sampai akhir berkas) yang menggantikan bagian yang sama di `auth_login.php`. |
| `render_test.php`, `render_stub.php` | Merender `login_view.php` tanpa Cacti dan memeriksa hasilnya (nama field, escaping, pesan galat, realm). `php deploy/cacti/render_test.php` |
| `render_preview.php` | Menulis `preview/login.html` dan `preview/login-error.html` untuk dilihat di browser. |
| `preview/` | Salinan statis hasil `render_preview.php`. Jangan diedit tangan. |

## Cara kerja pemasangan

`auth_login.php` di server berisi logika login di bagian atas dan HTML di bagian bawah. Bagian atas tidak disentuh. Pemasangan memotong berkas asli tepat sebelum baris `<!DOCTYPE HTML PUBLIC "-//W3C...` (satu-satunya baris yang diawali tag itu di kolom pertama) lalu menyambungkan `login_view.php`. Baris `print "<!DOCTYPE ...` di dalam fungsi PHP tidak ikut, karena diawali spasi dan `print`.

## Pasang (root di server Cacti)

```bash
CACTI=/usr/share/nginx/html/cacti
F=$CACTI/auth_login.php
cp -p $F $F.bak-$(date +%Y%m%d)
grep -c '^<!DOCTYPE HTML PUBLIC' $F
```

Perintah `grep -c` **harus mencetak `1`**. Kalau bukan, berhenti dan jangan lanjut.

Kirim `login_view.php` dari komputer Anda dengan `scp` (jangan di-paste ke terminal, paste panjang terbukti terpotong):

```bash
scp deploy/cacti/login_view.php cacti_116.66.200.18:/tmp/login_view.php
```

Di server, rakit berkas baru di `/tmp`, periksa sintaks, baru pasang:

```bash
N=$(grep -n '^<!DOCTYPE HTML PUBLIC' $F | cut -d: -f1)
head -n $((N-1)) $F > /tmp/auth_login.new
cat /tmp/login_view.php >> /tmp/auth_login.new
php -l /tmp/auth_login.new
```

`php -l` harus mencetak `No syntax errors detected`. Kalau tidak, berhenti. Kalau bersih:

```bash
cat /tmp/auth_login.new > $F
rm -f /tmp/auth_login.new /tmp/login_view.php
```

Perintah `cat >` mempertahankan pemilik dan izin berkas lama.

## Uji

```bash
curl -s https://cacti-clone.wimax.net.id/ | grep -c 'name="login_username"'   # harus 1
```

Buka halamannya, coba password salah (pesan galat muncul dan nama pengguna tetap terisi), lalu login dengan akun Anda.

## Kembalikan

```bash
cp -p $F.bak-<tanggal> $F
```

Pembaruan Cacti dapat menimpa `auth_login.php`; pasang ulang dengan langkah yang sama.
