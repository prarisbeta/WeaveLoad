# Integrasi MCP Konsol Gateway dengan Aplikasi Pihak Ketiga

Konsol Gateway menyediakan MCP (Model Context Protocol) lewat **dua jalur** yang menjalankan tool yang sama:

| Jalur | Dipakai oleh | Cara kerja |
|---|---|---|
| **HTTP** `POST /mcp` | Klien yang menerima URL + header: Claude Code, Cursor, VS Code, n8n, Dify, MCP Inspector, skrip | Langsung ke gateway, tanpa memasang apa pun di sisi klien |
| **stdio** `konsolgw-mcp` | Klien yang menjalankan perintah lokal: Claude Desktop, Antigravity | Biner kecil yang memanggil REST `/api/v1` gateway |

Keduanya memakai **token API** (bagian 2). Sebelum perbaikan ini tidak ada cara membuat token, sehingga MCP tidak bisa dikonfigurasi dari aplikasi lain.

---

## 1. Prinsip keamanan

1. **Read-only.** Token hanya bisa membaca status, backend, server, node, dan insiden. Token tidak bisa mengubah konfigurasi, server, pengguna, atau pengaturan. Token bertindak sebagai peran *Auditor*; setiap panggilan tool melewati pemeriksaan autentikasi dan kapabilitas yang sama dengan `/api/v1`.
2. **AI bukan trust root.** `propose_action` hanya **mencatat usulan** sebagai alert aktif di halaman **Alerts** untuk ditinjau operator. Tidak ada yang dieksekusi.
3. **Token disimpan sebagai hash** (SHA-256). Nilai asli tampil **sekali** saat dibuat. Pencabutan berlaku seketika.
4. **Hanya token.** `/mcp` menolak cookie sesi browser, sehingga tidak bisa dipicu dari halaman web lain (CSRF).
5. Pembuatan dan pencabutan token, serta setiap usulan, **tercatat di audit log** (`api_token.create`, `api_token.revoke`, `proposal.create`).

---

## 2. Membuat token

1. Masuk sebagai admin, buka **Konfigurasi**, panel **Setup Integrasi MCP & AI**, bagian **Token API**.
2. Isi nama (mis. aplikasi yang memakainya), klik **Buat token**.
3. Salin token (`kgw_...`) **sekarang**; tidak akan ditampilkan lagi. Token baru otomatis terisi di kolom token panel, sehingga potongan konfigurasi di bawahnya langsung siap salin.
4. Satu token per aplikasi, supaya bisa dicabut sendiri-sendiri. Kolom *Terakhir dipakai* membantu menemukan token yang tidak terpakai.

Panel **Konfigurasi → Setup MCP / AI** menghasilkan potongan konfigurasi siap salin untuk tiap klien (isi token di kolom yang tersedia) dan tombol **Uji** yang memeriksa REST dan MCP **hanya dengan token** (tanpa sesi login Anda).

---

## 3. Jalur HTTP: `POST /mcp`

* URL: `https://<alamat-gateway>:9443/mcp` (sama dengan alamat GUI).
* Header: `Authorization: Bearer kgw_...`
* Transport: *Streamable HTTP* bentuk sederhana. Tiap `POST` dijawab dengan satu body JSON; notifikasi dijawab `202`; `GET`/`DELETE` dijawab `405` (tidak ada stream server-ke-klien).
* Versi protokol yang didukung: `2025-06-18`, `2025-03-26`, `2024-11-05` (dinegosiasikan saat `initialize`).
* CORS: `OPTIONS /mcp` dijawab tanpa kredensial dan mengizinkan header `Authorization`, sehingga klien berbasis browser bisa memakainya.

### Claude Code
```bash
claude mcp add --transport http konsol-gateway https://103.31.159.8:9443/mcp --header "Authorization: Bearer kgw_..."
```

### Cursor / VS Code / n8n / klien MCP HTTP lain (`mcp.json`)
```json
{
  "mcpServers": {
    "konsol-gateway": {
      "url": "https://103.31.159.8:9443/mcp",
      "headers": { "Authorization": "Bearer kgw_..." }
    }
  }
}
```

### Claude Desktop (lewat `mcp-remote`, butuh Node.js)
```json
{
  "mcpServers": {
    "konsol-gateway": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://103.31.159.8:9443/mcp", "--header", "Authorization: Bearer kgw_..."],
      "env": { "NODE_EXTRA_CA_CERTS": "C:\\path\\haproxy-gui-ca.pem" }
    }
  }
}
```

### Uji cepat dengan curl
```bash
curl -sk https://103.31.159.8:9443/mcp \
  -H "Authorization: Bearer kgw_..." -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Windows `cmd.exe` tidak mengenali kutip tunggal, sehingga body terkirim dengan tanda kutip ikut dan dijawab `Parse error` (-32700). Pakai kutip ganda ber-escape:
```bat
curl -sk https://103.31.159.8:9443/mcp -H "Authorization: Bearer kgw_..." -H "Content-Type: application/json" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"
```
Jawaban `Parse error` justru menandakan token diterima (token salah dijawab HTTP 401).

### Catatan jaringan dan TLS
* **Jangkauan.** Alamat `:9443` hanya menerima IP di `/etc/haproxy/maps/admin_allow.lst` (VPN). Aplikasi cloud (mis. claude.ai web) tidak bisa menjangkaunya kecuali IP-nya diizinkan atau gateway dipublikasikan lewat jalur lain; itu keputusan jaringan, bukan perubahan aplikasi.
* **Sertifikat self-signed.** GUI diakses lewat IP dengan sertifikat `haproxy-gui.pem`. Klien harus memercayainya: pasang sertifikatnya sebagai CA tepercaya (Node: `NODE_EXTRA_CA_CERTS`). `NODE_TLS_REJECT_UNAUTHORIZED=0` hanya untuk uji.

---

## 4. Jalur stdio: `konsolgw-mcp`

Variabel lingkungan:

| Variabel | Arti | Bawaan |
|---|---|---|
| `KONSOLGW_API_URL` | Basis REST gateway | `http://127.0.0.1:9900/api/v1` (di server). Dari luar: `https://<alamat>:9443/api/v1` |
| `KONSOLGW_API_TOKEN` | Token API | wajib |
| `KONSOLGW_INSECURE` | `1` = terima sertifikat self-signed | kosong |

Bawaan sebelumnya (`http://localhost:8080`) salah karena gateway tidak mendengarkan di port itu.

### Claude Desktop (`claude_desktop_config.json`) / Antigravity (`mcp_config.json`)
```json
{
  "mcpServers": {
    "konsol-gateway": {
      "command": "konsolgw-mcp",
      "env": {
        "KONSOLGW_API_URL": "https://103.31.159.8:9443/api/v1",
        "KONSOLGW_API_TOKEN": "kgw_...",
        "KONSOLGW_INSECURE": "1"
      }
    }
  }
}
```

Uji tangan lewat stdio:
```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | KONSOLGW_API_TOKEN=kgw_... konsolgw-mcp
```

---

## 5. Tool

| Tool | Jenis | Deskripsi | Argumen |
|---|---|---|---|
| `get_status` | baca | Status HAProxy, sesi, CPU/Memori/Disk | — |
| `list_nodes` | baca | Node (host) dan pool yang memakainya | — |
| `list_backends` | baca | Backend, status, server UP/DOWN, sesi | — |
| `list_servers` | baca | Semua server di semua backend | — |
| `get_traffic_summary` | baca | Analisis trafik dari access log: total request, 5xx dan rasionya, latensi rata-rata, IP, path, host teratas, backend terlambat | `lines` 100-5000 (opsional, default 1000) |
| `get_traffic_timeseries` | baca | Deret waktu request, 4xx, 5xx, dan latensi per irisan waktu (irisan kosong tetap ditampilkan) untuk menentukan kapan lonjakan atau gangguan terjadi | `minutes` 1-360 (default 60), `step_minutes`, `backend` (opsional) |
| `get_top_error_paths` | baca | Path dan IP penyebab 4xx/5xx terbanyak, dengan status, backend, dan IP teratas per path | `class` 4xx/5xx/all, `lines` 100-5000, `limit` 1-25 (opsional) |
| `get_ip_profile` | baca | Profil satu IP: skor risiko, negara dan ASN (`geo`), deteksi keamanan, threat intel (bila aktif), dan pola request terbarunya | `ip` (wajib) |
| `list_security_events` | baca | Deteksi keamanan (halaman Security): brute force, path scan, sensitive probe, anomali rate, threat intel, dsb., terbaru dulu, dengan total, 10 IP berisiko tertinggi, dan `ip_info` per IP: `country`, `country_name`, `asn`, `as_org` (GeoIP) dan `isp` (AbuseIPDB) | `rule`, `severity`, `status`, `ip`, `since` 1h/24h/7d (default 24h), `limit` 1-200, `page` (opsional) |
| `get_security_event` | baca | Detail satu deteksi beserta evidence, profil risiko, serta negara/ASN/ISP IP subjeknya (`ip_info`) | `id` (wajib) |
| `get_waf_top_rules` | baca | ID aturan WAF paling sering muncul dalam 7 hari terakhir, dengan jumlah hit | `limit` 1-50 (opsional, default 10) |
| `get_waiting_room` | baca | Jumlah pengunjung di ruang tunggu (HTTP 429): sedang menunggu, sudah diloloskan, menyerah, per pool. Perkiraan dari log; dihitung per IP klien | `minutes` 1-60 (opsional, default 10) |
| `get_active_sessions` | baca | Sesi aktif langsung per node (host backend), dengan rincian pool/server, node tersibuk lebih dulu | — |
| `list_incidents` | baca | Daftar insiden | `status`, `severity`, `q` (opsional) |
| `get_incident` | baca | Detail insiden + catatan + event terkait | `id` (wajib) |
| `list_blocked_ips` | baca | Semua target yang ditolak sekarang, digabung dari blocklist, blokir policy, jebakan URL, kelompok, crawler palsu, dan WAF | `source`, `frontend`, `since` (`1h`/`24h`/`7d`) |
| `get_block_reason` | baca | Mengapa satu IP ditolak: sumber, frontend, host, hitungan, apakah HAProxy memberlakukannya | `ip` (wajib) |
| `list_attack_clusters` | baca | Kelompok IP yang bertindak serupa (fingerprint, jaringan, ASN) | `since`, `frontend` |
| `get_frontend_attacks` | baca | Aktivitas serangan per frontend dan rule yang menyala | `since` |
| `get_ai_crawler_activity` | baca | Crawler AI yang UA-nya tidak terverifikasi (`fake_crawler`) | `since`, `frontend` |
| `propose_unblock` | usulan | Mengusulkan melepas blokir satu IP. Tidak dieksekusi: menunggu persetujuan operator (`MaxMode: propose`) | `ip`, `reason`, `evidence` (wajib) |
| `propose_block_cluster` | usulan | Mengusulkan blokir satu kelompok: kelompok jaringan sebagai satu CIDR `/24` atau `/48`, kelompok fingerprint per IP. Kelompok ASN ditolak. Menunggu persetujuan | `cluster_id`, `reason` (wajib) |
| `propose_action` | usulan | Mencatat usulan untuk operator (tidak mengeksekusi) | `reason`, `evidence` (wajib, maks 2000 karakter) |

Alamat IPv4-mapped (`::ffff:18.141.238.237`) selalu ditulis sebagai IPv4 biasa (`18.141.238.237`), di output maupun sebagai argumen.

Negara dan ASN berasal dari database GeoIP offline (`KONSOLGW_GEOIP=dbip` untuk DB-IP Lite yang diunduh otomatis tiap bulan, atau `KONSOLGW_GEOIP_COUNTRY_DB` / `KONSOLGW_GEOIP_ASN_DB` untuk file MaxMind GeoLite2). Tanpa database itu, negara hanya muncul untuk IP yang pernah dicek AbuseIPDB. Data DB-IP Lite berlisensi CC BY 4.0 (kredit tampil di halaman Security).

Tool baca ditandai `readOnlyHint`, sehingga klien dapat melewati konfirmasi untuknya. Jika API menjawab error (mis. token salah, HTTP 401/403), tool mengembalikan `isError: true` dengan statusnya, bukan seolah-olah sukses.

## 6. REST `/api/v1` (untuk skrip dan n8n tanpa MCP)

Header yang sama: `Authorization: Bearer kgw_...`

* `GET /api/v1/status`, `/backends`, `/servers`, `/nodes`, `/incidents`, `/incidents/{id}`
* `POST /api/v1/proposals` dengan body `{"reason":"...","evidence":"..."}` → `201 {"success":true,"data":{"id":N}}`

## 7. Pengujian otomatis

* `internal/mcp`: protokol (negosiasi versi, notifikasi, batch, error), tool, dan transport HTTP.
* `internal/web/mcp_test.go`: `/mcp` end-to-end melalui middleware autentikasi sungguhan; membuktikan token tidak bisa menjangkau lebih dari yang diizinkan `/api/v1` (tool dijawab HTTP 403), dan `propose_action` bekerja dengan token tanpa CSRF.
* `internal/auth/apitoken_test.go`: token, pencabutan, penolakan sesi pada `/mcp`, CSRF hanya dilewati untuk token.
* `internal/store/apitokens_test.go`: hash, verifikasi, pencabutan, `last_used`.
* `cmd/konsolgw-mcp/main_test.go`: transport stdio terhadap API tiruan.
