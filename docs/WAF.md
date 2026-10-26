# WAF (halaman Integrasi)

Konsol membaca agen WAF di host yang sama (OWASP Coraza dengan CRS v4, berjalan sebagai agen SPOE untuk HAProxy). Konsol **hanya membaca**: status, metrik, log, dan memeriksa apakah `haproxy.cfg` sudah terhubung. Konsol tidak menulis `haproxy.cfg` dan tidak menjalankan perintah ke agen pada tahap ini.

## Cara kerja

1. HAProxy mengirim setiap request (header, query, body yang di-buffer) ke agen lewat SPOE.
2. Agen menilai request dengan rule CRS dan menjawab lewat variabel `txn.waf.action`, `status`, `ruleid`, `error`.
3. **HAProxy yang memutuskan.** Tanpa baris `deny` di haproxy.cfg, WAF hanya mencatat (mode deteksi).
4. Log JSON agen dibaca Konsol → deteksi `waf_block` (skor anomali melewati ambang) dan `waf_anomaly` (rule serangan cocok tanpa vonis) → Security, Alerts, Incidents, skor risiko IP.
5. `waf_block` dengan skor risiko ≥ 60 mengajukan usulan `block_ip` ke Policy Engine. Usulan WAF **selalu menunggu persetujuan manusia**, apa pun mode Policy-nya.

## Mengaktifkan di Konsol

Di `/etc/haproxy-gui/env` (butuh edisi Pro):

```
KONSOLGW_WAF=1
KONSOLGW_WAF_METRICS_URL=http://127.0.0.1:9101
KONSOLGW_WAF_LOG=/var/log/waf/waf.log
```

Lalu `systemctl restart haproxy-gui` dan buka **Integrasi** di menu Keamanan. Halaman itu menampilkan potongan konfigurasi HAProxy yang siap disalin.

## Aturan keselamatan (jangan dilanggar)

- **Fail-open.** Jangan pernah membuat `deny` untuk `txn.waf.error`. Agen yang mati atau lambat akan membuat semua situs menjawab 500. Konsol memberi peringatan bila aturan itu ada.
- **Deteksi dulu.** Jalankan agen dengan `SecRuleEngine DetectionOnly` dan biarkan baris `deny` dikomentari minimal satu minggu. Periksa false positive di halaman Integrasi dan Security (login SSO, upload, JSON API).
- **Paranoia level 1** untuk awal. Rule lokal memakai ID 100000 sampai 189999 (diabaikan oleh penghitung serangan).
- **Batasi sumber daya agen** (systemd `CPUQuota`/`MemoryLimit`); server berbagi dengan HAProxy produksi. Pantau p95 penanganan di halaman Integrasi (peringatan di atas 200 ms).
- Aktifkan hanya untuk frontend/host yang dipilih, bukan semua sekaligus.

## Agen

- Log harus berformat JSON (`log_format: json`) dengan `log_file` di path yang sama dengan `KONSOLGW_WAF_LOG`; user `haproxy-gui` harus bisa membacanya (grup `haproxy`).
- Jalankan agen dengan `--metrics-addr 127.0.0.1:9101` (mengaktifkan `/metrics` dan `/healthz`).
- `default_application` wajib diisi.
- Pemasangan agen (binary, unit systemd, `config.yaml`) dilakukan manual; Konsol tidak memasangnya.

## Pemulihan

Matikan WAF dengan membuang `filter spoe` dari frontend lewat editor /config (atau rollback konfigurasi), lalu `systemctl stop` agen. Karena fail-open, menghentikan agen saja tidak memutus layanan.
