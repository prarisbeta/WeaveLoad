# VPN Akses Admin — Tahap 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Admin menambah, melihat, dan mencabut perangkat WireGuard dari GUI, lalu tersambung ke server itu. Tidak ada port yang ditutup.

**Architecture:** Satu binary baru `konsolgw-vpnd` menanam `wireguard-go` dan juga menjadi helper (`run`, `init`, `add`, `remove`, `status`). Keadaan disimpan root-only di `/etc/haproxy-gui/vpn/state.json`. GUI memanggilnya lewat `sudo`, seperti helper sertifikat.

**Tech Stack:** Go 1.26, `golang.zx2c4.com/wireguard`, `rsc.io/qr`, `golang.org/x/crypto/curve25519`, systemd 219, html/template + htmx.

**Spec:** `docs/superpowers/specs/2026-12-30-gui-vpn-admin-design.md`

## Global Constraints

- Server 1: CentOS 7, kernel 3.10, systemd 219, firewalld. Server 2: Ubuntu 24.04.
- Jaringan: server 1 `10.77.1.0/24`, server 2 `10.77.2.0/24`, server `.1`, UDP `51820`, antarmuka `wg0`.
- Profil perangkat: `AllowedIPs = <alamat server>/32`, tanpa baris `DNS`.
- Kunci privat perangkat tidak pernah disimpan, dicatat di log, atau dicatat di Jejak Audit. Halaman hasil `Cache-Control: no-store`.
- Nama perangkat: `^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`, unik tanpa membedakan huruf besar.
- Semua rute VPN: `requireAuth` + `CapManageUsers`; POST juga `RequireCSRF`.
- Tidak ada `style=` baru di template; tidak ada sumber eksternal.
- Teks antarmuka Indonesia; label menu `nav_vpn` di empat bahasa.

## Review Focus

- Argumen helper bermusuhan (nama berisi baris baru, `-`, spasi; kunci bukan 32 byte): ditolak, file keadaan tidak berubah.
- Dua admin menambah bersamaan: dua alamat berbeda, tidak ada yang hilang.
- `state.json` rusak atau terpotong: helper berhenti dengan galat dan tidak menimpanya.
- Kunci publik yang sama ditambahkan dua kali: ditolak.
- `init` dijalankan lagi pada server yang sudah punya keadaan: menolak, kunci server tidak diganti.

---

### Task 1: Paket `internal/vpn` — keadaan, kunci, profil, UAPI

**Files:** Create `internal/vpn/state.go`, `internal/vpn/wire.go`; Test `internal/vpn/vpn_test.go`

**Interfaces (Produces):**
- `type Peer struct{ Name, PublicKey, IP, CreatedBy string; CreatedAt time.Time }` (kunci base64)
- `type State struct{ PrivateKey, Subnet, Endpoint string; ListenPort int; Peers []Peer }`
- `func NewState(subnet, endpoint string) (State, error)`
- `func Load(path string) (State, error)`; `func (s State) Save(path string) error` (0600, tulis ke file sementara lalu rename)
- `func Update(path string, fn func(State) (State, error)) (State, error)` — memegang kunci file `path+".lock"` (`O_EXCL` dengan ulang sampai 5 detik)
- `func (s State) Add(name, pubKey, by string, now time.Time) (State, Peer, error)`; `func (s State) Remove(name string) (State, Peer, error)` (mengembalikan salinan; tidak memutasi)
- `func GenerateKey() (priv, pub string, err error)`; `func PublicKey(priv string) (string, error)`
- `func (s State) ServerIP() string`
- `func (s State) UAPI() (string, error)` — `private_key`, `listen_port`, `replace_peers=true`, lalu per perangkat `public_key` hex dan `allowed_ip=<ip>/32`
- `type PeerStatus struct{ LastHandshake time.Time; RxBytes, TxBytes int64 }`; `func ParseStatus(get string) map[string]PeerStatus` (kunci: kunci publik base64)
- `func ClientConfig(s State, p Peer, priv string) (string, error)`

- [ ] **Step 1: Tulis tes gagal** `vpn_test.go`: `TestAdd_GivesNextFreeAddress` (`.2`, `.3`, lalu setelah mencabut `.2` perangkat baru mendapat `.2`); `TestAdd_Rejects` (tabel: nama `""`, `"-x"`, `"a b"`, `"a\nb"`, 33 karakter, nama ganda beda huruf, kunci `"abc"`, kunci ganda); `TestAdd_Full` (253 perangkat lalu galat); `TestSaveLoad_Mode0600`; `TestLoad_CorruptIsError`; `TestUpdate_Concurrent` (20 goroutine, 20 perangkat, alamat unik); `TestUAPI` (baris persis); `TestParseStatus`; `TestClientConfig` berisi `AllowedIPs = 10.77.1.1/32`, `Endpoint = <ip>:51820`, `PersistentKeepalive = 25`, tanpa `DNS`; `TestGenerateKey_PublicMatches`.
- [ ] **Step 2: Jalankan** `bash .superpowers/sdd/t.sh ./internal/vpn/` — Expected: gagal kompilasi.
- [ ] **Step 3: Implementasi.**
- [ ] **Step 4: Jalankan lagi** — Expected: `ok haproxy-gui/internal/vpn`.
- [ ] **Step 5: Commit** `feat: keep the admin VPN's devices and keys`

### Task 2: `cmd/konsolgw-vpnd` — CLI dan daemon

**Files:** Create `cmd/konsolgw-vpnd/main.go`, `cmd/konsolgw-vpnd/run_linux.go`; Test `cmd/konsolgw-vpnd/main_test.go`; Modify `go.mod`, `release.sh`, `Makefile`

**Interfaces:**
- Consumes: paket Task 1.
- Produces: `konsolgw-vpnd init <subnet> <endpoint-ip>`, `add <nama> <kunci-publik> <email>`, `remove <nama>`, `status`, `run`. Keluaran JSON di stdout: `add`/`remove` → `Peer`; `status` → `Status{Running bool; ServerPublicKey, Endpoint, ServerIP string; Peers []struct{Peer; PeerStatus}}` (tipe `vpn.Status`, ditambahkan di `internal/vpn/wire.go`; tidak pernah memuat kunci privat). Galat: stderr, exit 1.
- `func command(args []string, statePath string, apply func(uapi string) error, get func() (string, error), out io.Writer) error`

- [ ] **Step 1: Tes gagal** `main_test.go`: `TestInit_RefusesExisting`; `TestAdd_PushesToDevice` (`apply` menerima UAPI berisi kunci baru); `TestAdd_RejectsBadArgs_LeavesStateUntouched`; `TestRemove`; `TestStatus_NoPrivateKey` (keluaran tidak mengandung kunci privat server); `TestStatus_DeviceDown` (`get` galat → `Running:false`).
- [ ] **Step 2:** `bash .superpowers/sdd/t.sh ./cmd/konsolgw-vpnd/` — Expected: gagal kompilasi.
- [ ] **Step 3: Implementasi.** `run`: `tun.CreateTUN("wg0", 1420)`, `device.NewDevice`, `IpcSet(UAPI)`, `Up`, `ip addr add <server>/24 dev wg0`, `ip link set wg0 up`, tulis `0` ke `/proc/sys/net/ipv4/conf/wg0/forwarding` (gagal = berhenti), lalu layani soket UAPI (`ipc.UAPIOpen`, `ipc.UAPIListen`, `device.IpcHandle`). `add`/`remove` berbicara ke soket itu; bila daemon mati, `add`/`remove` gagal tanpa mengubah keadaan. Periksa tanda tangan dengan `go doc` sebelum menulis.
- [ ] **Step 4:** Expected: `ok`. `GOOS=linux CGO_ENABLED=0 go build ./cmd/konsolgw-vpnd` berhasil.
- [ ] **Step 5: Commit** `feat: add konsolgw-vpnd`

### Task 3: Uji jabat tangan nyata di Docker

**Files:** Create `deploy/vpn-itest.sh` (tidak ikut rilis)

- [ ] **Step 1: Tulis skrip:** jaringan Docker sementara; kontainer server (`--cap-add NET_ADMIN --device /dev/net/tun`) menjalankan `init` + `run` + `add`; kontainer klien membuat antarmuka dari profil; `ping 10.77.9.1` harus berhasil, `status` menunjukkan jabat tangan; setelah `remove`, `ping` harus gagal; `/proc/sys/net/ipv4/conf/wg0/forwarding` harus `0`. Kontainer dan jaringan dihapus lewat `trap`.
- [ ] **Step 2: Jalankan** `bash deploy/vpn-itest.sh` — Expected: `PASS  handshake`, `PASS  revoked`, `PASS  forwarding off`. Bila kernel Docker tidak menyediakan WireGuard klien, pakai `konsolgw-vpnd` kedua sebagai klien dan catat sebagai `Ruling:`.
- [ ] **Step 3: Commit** `test: handshake and revoke against a real tunnel`

### Task 4: Halaman VPN

**Files:** Create `internal/vpn/control.go`, `internal/web/vpn.go`, `cmd/haproxy-gui/templates/vpn.html`; Modify `cmd/haproxy-gui/routes.go`, `cmd/haproxy-gui/main.go`, `internal/web/nav.go`, `internal/web/nav_test.go`, `internal/i18n/i18n.go`, `cmd/haproxy-gui/static/app.css`, `cmd/haproxy-gui/templates_test.go`; Test `internal/web/vpn_test.go`

**Interfaces:**
- Consumes: `vpn.Status`, `vpn.Peer`, `vpn.GenerateKey`, `vpn.ClientConfig`.
- Produces: `type Control struct{ Script, SudoBin string }` dengan `Status() (vpn.Status, error)`, `Add(name, pubKey, by string) (vpn.Peer, error)`, `Remove(name string) error` (pesan galat dari stderr helper). `web.VPNPage{Control; Audit; Templates}` dengan `Page`, `Add`, `Remove`; rute `GET /vpn`, `POST /api/vpn/add`, `POST /api/vpn/remove`. Profil dibuat di GUI dari `Status` (kunci publik server, endpoint) dan kunci privat yang baru dibuat; `ClientConfig` karena itu menerima `serverPublicKey`, `endpoint`, `serverIP` lewat struct `vpn.ClientParams` (ubah tanda tangan Task 1 menjadi `ClientConfig(p ClientParams) string`).

- [ ] **Step 1: Tes gagal** `vpn_test.go`: `TestVPNAdd_ShowsConfigOnce` (badan berisi `PrivateKey =` dan `data:image/png;base64,`, header `Cache-Control: no-store`); `TestVPNAdd_PrivateKeyNotInAudit` (audit `vpn.add` target nama, detail alamat saja); `TestVPNAdd_HelperErrorShown`; `TestVPNPage_NotRunning` (teks "VPN tidak berjalan", tanpa formulir tambah); `TestVPNRemove_Audits`. Di `templates_test.go`: kasus `vpn.html` dan rute di `routes_test` yang menolak peran tanpa `CapManageUsers` (403).
- [ ] **Step 2:** `bash .superpowers/sdd/t.sh ./...` — Expected: gagal.
- [ ] **Step 3: Implementasi.** QR: `rsc.io/qr` → PNG → `data:` URI (`template.URL`). Tabel: nama, alamat, jabat tangan terakhir, masuk/keluar (`bytes`), dibuat oleh, tombol Cabut dengan `data-confirm`. Bila belum pernah jabat tangan, tampilkan petunjuk memeriksa UDP 51820. Menu di kelompok Sistem dengan `CapManageUsers`.
- [ ] **Step 4:** Expected: semua `ok`. Cek preview di 375 dan 1280 px tanpa geser horizontal.
- [ ] **Step 5: Commit** `feat: manage VPN devices from the GUI`

### Task 5: Pemasangan

**Files:** Create `deploy/install-vpn.sh`, `deploy/konsolgw-vpnd.service`; Modify `deploy/sudoers.haproxy-gui`, `deploy/apply-release.sh`, `deploy/haproxy-gui-snapshot.sh`, `release.sh`, `README.md`

**Interfaces:** Consumes binary Task 2. Helper = `/usr/local/sbin/haproxy-gui-vpn` berisi `exec /usr/local/bin/konsolgw-vpnd "$@"`, tetapi hanya meneruskan `add`, `remove`, `status`.

- [ ] **Step 1:** `install-vpn.sh <subnet> <ip-publik>`: berhenti tanpa mengubah apa pun bila `/dev/net/tun` tidak ada; pasang binary, helper, unit; `init` bila `state.json` belum ada; buka UDP 51820 (`firewall-cmd --add-port` dan `--permanent --add-port`, tanpa `--reload`; atau `ufw allow`); `systemctl enable --now konsolgw-vpnd`.
- [ ] **Step 2:** `apply-release.sh`: pasang helper dan binary; restart `konsolgw-vpnd` hanya bila sudah aktif dan binary berubah. `snapshot`: tambah binary, helper, unit ke `FILES` dan `/etc/haproxy-gui/vpn` ke `DIRS`.
- [ ] **Step 3: Verifikasi:** `bash -n` semua skrip; `visudo -cf deploy/sudoers.haproxy-gui` di kontainer; `./release.sh` lalu `tar tzf` memuat `bin/konsolgw-vpnd` dan `deploy/install-vpn.sh`.
- [ ] **Step 4: Commit** `feat: install the VPN service`

### Task 6: Uji di server (dijalankan admin)

- [ ] Server 2: pasang rilis, `sudo bash deploy/install-vpn.sh 10.77.2.0/24 116.66.200.34`.
- [ ] Tambah satu perangkat dari halaman VPN, pasang profil, sambung.
- [ ] Buka `https://10.77.2.1:9443` dan `ssh -p 2212 pratama@10.77.2.1`.
- [ ] Cabut perangkat; sambungan harus putus.
- [ ] Ulangi di server 1 dengan `10.77.1.0/24 103.31.159.8` setelah semua di atas lulus.

## Tidak termasuk

Penguncian port (tahap 2, rencana tersendiri).
