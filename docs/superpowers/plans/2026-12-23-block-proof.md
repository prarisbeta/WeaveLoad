# Uji Blokir (Bagian A): Rencana Implementasi

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Halaman IP Diblok menulis "Terbukti" hanya untuk IP yang benar-benar dijawab 403 oleh HAProxy yang sedang berjalan, dan memberi peringatan saat ada yang bocor.

**Architecture:** GUI memasang socket unix `accept-proxy` di frontend publik. Paket baru `internal/blockproof` mengirim request dengan alamat sumber target lewat socket itu, menilai jawabannya, dan menyimpan putusan di SQLite. Halaman, API, dan alert membaca putusan tersimpan.

**Tech Stack:** Go 1.26 (stdlib), SQLite, `html/template`, HAProxy 2.8 dan 3.4.

**Spec:** `docs/superpowers/specs/2026-12-23-block-proof-traffic-time-machine-design.md` (bagian 2, 4, 5)

## Global Constraints

- Tanpa dependensi Go baru. Komentar kode berbahasa Inggris; teks UI berbahasa Indonesia.
- Socket: `/var/lib/haproxy/gui-probe-<frontend>.sock`, `accept-proxy name gui_probe user root group haproxy mode 660`. Tidak ada port TCP baru.
- Kontrol: `192.0.2.1`. Host uji: `gui-probe.invalid`. Terblokir = 403, lolos = 204.
- Status: `proven`, `leak`, `allowlisted`, `not_installed`, `unknown`. Urutan terburuk: `leak`, `not_installed`, `unknown`, `allowlisted`, `proven`.
- Putaran: tiap 10 menit, maksimal 200 target, paling lama belum diuji lebih dulu.
- Kegagalan uji tidak pernah membatalkan atau memperlambat blokir.
- `POST /api/blocklist/probe` butuh `runtime_control`; `POST /api/blocklist/probe/install` butuh `manage_config`; keduanya CSRF.
- Jumlah `style=` di `blocked.html` tetap 4 dan `secops.html` tetap 2 (`inline_style_test.go`).
- Tes: `bash scripts/gotest.sh <paket>`. Docker Desktop harus menyala. Bila Docker mati karena memori host, tutup aplikasi berat; jangan lewati tes.
- Commit `<type>: <description>`, diakhiri `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`.
- Jangan pernah menguji dengan memblokir IP operator. Perintah di server dijalankan pengguna sendiri.

## Review Focus

- IP Cloudflare sendiri ada di blocklist: aturan deny mengecualikan koneksi langsung dari Cloudflare, jadi statusnya `leak` dengan penjelasan itu, bukan teks bocor biasa (Task 3).
- Baris blocklist yang bukan IP atau CIDR: `unknown` dengan alasan, dan target lain tetap diuji (Task 4).
- HAProxy sedang reload saat uji: `unknown`, `proven_since` tetap, tidak ada alert (Task 4, 7).
- Blocklist tidak terbaca: putusan lama tidak dihapus (Task 4).
- Banyak target bocor sekaligus: satu alert gabungan, bukan ratusan (Task 7).

## Peta File

| File | Tanggung jawab |
|---|---|
| `internal/haproxycfg/probe.go` (baru) | Pasang, lepas, deteksi blok uji |
| `internal/blockproof/probe.go` (baru) | Satu request lewat socket |
| `internal/blockproof/target.go` (baru) | Baca target, kunci kanonik, alamat yang diuji |
| `internal/blockproof/verdict.go` (baru) | Tabel putusan, fungsi murni |
| `internal/blockproof/prover.go` (baru) | Satu target, satu putaran, jadwal, alert |
| `internal/haproxylog/served.go` (baru) | Cari request yang dilayani dari target |
| `internal/store/blockproof.go` (baru) | Tabel `block_proofs` |
| `internal/runtime/client.go` (ubah) | `MatchACL` |
| `internal/blocked/blocked.go` (ubah) | Gabungkan putusan ke `Entry` |
| `internal/web/blockproof_actions.go` (baru) | Dua rute POST |
| `internal/web/blocked.go`, `labels.go`, `policy.go`, `blocked.html`, `secops.html` (ubah) | Tampilan |
| `internal/policy/executor.go`, `internal/web/acl.go` (ubah) | Kabari perubahan blocklist |
| `scripts/test_haproxy.sh` (baru) | Tes integrasi dengan HAProxy asli |

---

# Rilis A1

### Task 1: Blok config uji

**Files:** Create `internal/haproxycfg/probe.go`, `probe_test.go`; modify `internal/haproxycfg/blocklist.go` (`RemoveBlocklistDeny`)

**Interfaces:**
- Consumes: `frontendRange`, `BlocklistBegin/End`, `EnsureBlocklistDeny`
- Produces:
  - `func ProbeSocket(frontend string) string`
  - `func EnsureProbe(content string, frontends []string) (string, []string, error)`
  - `func RemoveProbe(content string) string`
  - `type ProbeState struct{ Blocklist, Probe bool }`
  - `func ProbeStates(content string, frontends []string) map[string]ProbeState` (frontend yang tidak ada tidak masuk map)

- [ ] **Step 1: Tulis tes gagal** (pakai `blCfg` dari `blocklist_test.go`)

```go
func TestEnsureProbe_PlacesBlocksAndIsIdempotent(t *testing.T) {
	base, _, _ := EnsureBlocklistDeny(blCfg, []string{"http_in", "https_in"})
	out, changed, err := EnsureProbe(base, []string{"http_in", "https_in"})
	if err != nil || len(changed) != 2 {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	for _, f := range []string{"http_in", "https_in"} {
		lines := strings.Split(out, "\n")
		start, end := frontendRange(lines, f)
		fe := strings.Join(lines[start:end], "\n")
		order := []string{"frontend " + f, "# haproxy-gui:probe begin",
			"bind unix@" + ProbeSocket(f) + " accept-proxy name gui_probe user root group haproxy mode 660",
			"http-request set-log-level silent if { so_name gui_probe }", "# haproxy-gui:probe end",
			BlocklistEnd, "# haproxy-gui:probe-answer begin",
			"http-request return status 204 if { so_name gui_probe }", "# haproxy-gui:probe-answer end"}
		last := -1
		for _, want := range order {
			i := strings.Index(fe, want)
			if i <= last {
				t.Fatalf("%s: %q missing or out of order", f, want)
			}
			last = i
		}
		if strings.Index(fe, "http-request") < strings.Index(fe, "probe begin") {
			t.Errorf("%s: a rule comes before the probe block", f)
		}
	}
	again, changed2, _ := EnsureProbe(out, []string{"http_in", "https_in"})
	if again != out || len(changed2) != 0 {
		t.Error("second run changed the config")
	}
	if RemoveProbe(out) != base {
		t.Error("RemoveProbe did not restore the config")
	}
	if RemoveBlocklistDeny(out) != blCfg {
		t.Error("removing the blocklist must remove the probe too")
	}
}
```

  Tes lain di file yang sama:
  - `TestEnsureProbe_NeedsBlocklist`: tanpa blok blocklist, `err != nil` dan content kembali tanpa perubahan.
  - `TestEnsureProbe_RepairsHalfInstalled`: hapus tiga baris `probe-answer`, lalu `EnsureProbe` menghasilkan teks yang sama dengan pemasangan penuh.
  - `TestProbeStates`: `Probe` hanya true bila kedua blok ada; frontend `ghost` tidak ada di map.
- [ ] **Step 2:** `bash scripts/gotest.sh ./internal/haproxycfg/` → FAIL, `undefined: EnsureProbe`.
- [ ] **Step 3: Implementasi.** `EnsureProbe` melepas blok uji di setiap frontend lalu memasangnya lagi, dan melaporkan frontend yang teksnya berubah. Blok pertama tepat setelah baris `frontend`, blok jawaban tepat setelah `BlocklistEnd`. Frontend tidak ada = error. Frontend `mode tcp` dilewati seperti di `EnsureBlocklistDeny`.
- [ ] **Step 4:** Jalankan lagi → PASS.
- [ ] **Step 5:** Commit `feat: add the block probe config blocks`.

### Task 2: Pengirim uji, dibuktikan di HAProxy 2.8 dan 3.4

Task ini adalah gerbang. Bila versi 3.4 gagal, berhenti dan laporkan; jangan lanjut ke Task 3.

**Files:** Create `internal/blockproof/probe.go`, `probe_test.go`, `haproxy_test.go` (`//go:build haproxy`), `scripts/test_haproxy.sh`

**Interfaces:**
- Consumes: `haproxycfg.EnsureBlocklistDeny`, `EnsureProbe`, `ProbeSocket`
- Produces: `func Send(ctx context.Context, socket string, src, cfIP netip.Addr) (int, error)`. `cfIP` kosong (`netip.Addr{}`) berarti jalur langsung.

- [ ] **Step 1: Tulis tes unit gagal** di `probe_test.go`, dengan listener unix palsu yang menyimpan byte yang diterima:

```go
// want prefix per case
{"v4", "203.0.113.9", "", "PROXY TCP4 203.0.113.9 127.0.0.1 40000 80\r\nGET / HTTP/1.1\r\nHost: gui-probe.invalid\r\n"},
{"v6", "2001:db8::1", "", "PROXY TCP6 2001:db8::1 ::1 40000 80\r\n"},
{"mapped", "::ffff:203.0.113.9", "", "PROXY TCP4 203.0.113.9 "},
{"cloudflare", "173.245.48.1", "203.0.113.9", "PROXY TCP4 173.245.48.1 "}, // body also has "CF-Connecting-IP: 203.0.113.9\r\n"
```

  Ditambah: jawaban `HTTP/1.1 403` menghasilkan 403; `netip.Addr{}` sebagai `src` ditolak tanpa membuka socket; IPv6 dengan zona ditolak; socket yang tidak menjawab memberi error dalam batas `ctx`.
- [ ] **Step 2:** `bash scripts/gotest.sh ./internal/blockproof/` → FAIL.
- [ ] **Step 3: Implementasi `Send`.** Satu koneksi per request, `Connection: close`, batas 2 detik atau deadline `ctx` bila lebih cepat, jawaban dibaca dengan `http.ReadResponse`.
- [ ] **Step 4:** Jalankan lagi → PASS.
- [ ] **Step 5: Tulis tes integrasi** `TestHAProxy_Probe`. Tes menulis config dengan `http_in` dan `https_in` (keduanya `bind` di port loopback tanpa TLS), backend yang selalu menjawab 200 (`http-request return status 200`), stats socket level admin, `log` UDP ke listener milik tes, serta blocklist berisi `203.0.113.9` dan `203.0.113.10`, allowlist berisi `203.0.113.10`. Config lewat `EnsureBlocklistDeny` dan `EnsureProbe`, lalu `haproxy -c`, lalu dijalankan. Untuk kedua frontend:

| Kasus | `src` | `cfIP` | Harapan |
|---|---|---|---|
| terblokir | 203.0.113.9 | | 403 |
| bersih | 192.0.2.1 | | 204 |
| allowlist | 203.0.113.10 | | 204 |
| Cloudflare terblokir | 173.245.48.1 | 203.0.113.9 | 403 |
| Cloudflare bersih | 173.245.48.1 | 192.0.2.1 | 204 |
| baris deny dihapus dari config | 203.0.113.9 | | 204 |

  Lalu: request biasa ke port TCP muncul di log UDP, sedangkan tidak ada baris log untuk request uji. Terakhir, jalankan proses HAProxy baru dengan `-sf <pid lama>` dan pastikan kasus pertama tetap 403.
- [ ] **Step 6: Tulis `scripts/test_haproxy.sh`:**

```bash
#!/usr/bin/env bash
# Run the block probe tests against a real HAProxy. Usage: test_haproxy.sh 3.4
set -euo pipefail
cd "$(dirname "$0")/.."
V="${1:?haproxy version, e.g. 2.8}"
mkdir -p tmp
export MSYS_NO_PATHCONV=1
docker run --rm -v "$PWD":/src -w /src -e CGO_ENABLED=0 \
  -v gocache:/root/.cache/go-build -v gomod:/go/pkg/mod \
  golang:1.26-alpine go test -c -tags haproxy -o tmp/blockproof.test ./internal/blockproof
docker run --rm --user root --entrypoint /t/blockproof.test \
  -v "$PWD/tmp":/t "haproxy:$V-alpine" -test.v -test.run TestHAProxy
```

- [ ] **Step 7:** `bash scripts/test_haproxy.sh 2.8` lalu `bash scripts/test_haproxy.sh 3.4` → keduanya `PASS`. Catat versi persis dari `haproxy -v` di spec 2.1, menggantikan kalimat "Versi 3.4 (server 2) belum teruji".
- [ ] **Step 8:** Commit `feat: probe HAProxy with a chosen source address`.

### Task 3: Target, putusan, dan `get acl`

**Files:** Create `internal/blockproof/target.go`, `verdict.go`, `target_test.go`, `verdict_test.go`; modify `internal/runtime/client.go`, `client_test.go`

**Interfaces:**
- Produces:
  - `func (c *Client) MatchACL(aclFile, ip string) (bool, error)`
  - `func Key(raw string) (string, error)`: IPv4-mapped menjadi IPv4, `/32` dan `/128` menjadi alamat tunggal, CIDR di-mask
  - `func Addrs(key string) ([]netip.Addr, error)`: satu alamat, atau alamat pertama dan terakhir CIDR
  - `const Proven, Leak, Allowlisted, NotInstalled, Unknown` (string sesuai Global Constraints)
  - `type Answer struct{ Code int; Err error }`
  - `type Input struct{ Frontend string; Addr netip.Addr; State haproxycfg.ProbeState; ControlDirect, ControlCF, Direct, CF Answer; InBlocklist, InAllowlist bool; MatchErr error }`
  - `type Verdict struct{ Status, Detail string }`
  - `func Judge(in Input) Verdict`, `func Worst(vs []Verdict) Verdict` (slice kosong = `unknown`)

- [ ] **Step 1: Tulis tes gagal.**
  - `TestJudge`: input dasar sehat (`State` lengkap, kontrol 204, jawaban 403, `InBlocklist`), lalu ubah satu hal per kasus:

| Perubahan | Status | Detail memuat |
|---|---|---|
| tidak ada | `proven` | |
| `State.Blocklist=false` atau `State.Probe=false` | `not_installed` | nama frontend |
| `Direct.Err` diisi | `unknown` | teks error |
| `CF.Code=503` | `unknown` | `503` |
| `ControlDirect.Code=403` | `unknown` | `aturan lain` |
| `MatchErr` diisi | `unknown` | teks error |
| `InAllowlist=true`, jawaban 204 | `allowlisted` | |
| `Direct.Code=204` | `leak` | frontend dan `langsung` |
| `CF.Code=204` | `leak` | frontend dan `Cloudflare` |
| `Direct.Code=204`, `Addr=173.245.48.5` | `leak` | `alamat Cloudflare tidak ditolak pada koneksi langsung` |
| `InBlocklist=false` | `unknown` | `Ditolak oleh aturan lain` |

  - `TestWorst`: untuk setiap pasangan status, pemenangnya mengikuti urutan di Global Constraints.
  - `TestKeyAndAddrs`: `::ffff:1.2.3.4` → `1.2.3.4`; `10.1.2.3/24` → `10.1.2.0/24` dengan alamat `10.1.2.0` dan `10.1.2.255`; `2001:db8::/126` → `2001:db8::` dan `2001:db8::3`; `1.2.3.4/32` → satu alamat; `abc`, kosong, dan `1.2.3.4\r\nX: y` → error.
  - `TestMatchACL`: perintah tepat `get acl <file> <ip>`; `type=ip, case=sensitive, match=yes, idx=tree, pattern="1.2.3.4"` → true; `match=no` → false; dua baris dengan salah satunya `yes` → true; `Unknown ACL identifier.` → error; socket yang menutup tanpa jawaban → error.
- [ ] **Step 2:** `bash scripts/gotest.sh ./internal/blockproof/ ./internal/runtime/` → FAIL.
- [ ] **Step 3: Implementasi.** `Judge` mengikuti urutan baris tabel 2.3 spec. `MatchACL` memakai `checkACLArgs`.
- [ ] **Step 4:** Jalankan lagi → PASS.
- [ ] **Step 5:** Commit `feat: judge block probe answers`.

### Task 4: Penyimpanan dan Prover

**Files:** Create `internal/store/blockproof.go`, `blockproof_test.go`, `internal/blockproof/prover.go`, `prover_test.go`; modify `internal/store/store.go` (schema)

**Interfaces:**
- Produces di `store`:
  - `type BlockProof struct{ Target, Status, Detail string; ProvenSince *time.Time; CheckedAt time.Time }`
  - `UpsertBlockProof(BlockProof) error`, `ListBlockProofs() (map[string]BlockProof, error)`, `DeleteBlockProof(target string) error`, `KeepBlockProofs(targets []string) error` (hapus baris selain daftar ini)
- Produces di `blockproof`:

```go
type Prover struct {
	Config    func() (string, error)   // active haproxy.cfg
	Targets   func() ([]string, error) // raw blocklist lines, comments removed
	Frontends []string
	ACL       interface{ MatchACL(aclFile, ip string) (bool, error) }
	Store     Store // the four store methods above
	Blocklist, Allowlist string
	Send      func(ctx context.Context, socket string, src, cfIP netip.Addr) (int, error) // nil means Send
	Now       func() time.Time // nil means time.Now
}
func (p *Prover) TestOne(ctx context.Context, target string) (store.BlockProof, error)
func (p *Prover) Round(ctx context.Context, limit int) (tested int, err error)
```

- [ ] **Step 1: Tulis tes gagal.** Store: simpan, timpa, baca, hapus, dan `KeepBlockProofs` (termasuk lebih dari 1000 target dan daftar kosong). Prover, dengan `Send` dan store palsu:
  - `TestTestOne_Proven`: semua jalur 403 → `proven`, `ProvenSince` = `Now()`; uji kedua 10 menit kemudian tidak mengubah `ProvenSince`.
  - `TestTestOne_ProvenSince`: setelah `proven`, hasil `unknown` mempertahankannya; hasil `leak`, `not_installed`, dan `allowlisted` mengosongkannya.
  - `TestTestOne_CIDR`: hanya alamat terakhir lolos → `leak`.
  - `TestRound_InvalidLineDoesNotStop`: baris `abc` tersimpan `unknown` dengan detail `bukan alamat IP atau CIDR`, target berikutnya tetap `proven`.
  - `TestRound_OldestFirst`: 3 target, `limit` 2: yang belum pernah diuji dan yang paling lama yang diuji.
  - `TestRound_ControlFailsOnce`: `Send` selalu error → semua target `unknown`, dan `Send` dipanggil paling banyak 2 kali per frontend.
  - `TestRound_KeepsRowsWhenBlocklistUnreadable`: `Targets` error → `Round` error dan tidak ada baris terhapus. Bila terbaca, baris target yang sudah tidak ada dihapus.
  - `TestTestOne_NoPublicFrontend`: config tanpa frontend publik → `unknown`.
- [ ] **Step 2:** `bash scripts/gotest.sh ./internal/store/ ./internal/blockproof/` → FAIL.
- [ ] **Step 3: Implementasi.** Tabel `block_proofs(target TEXT PRIMARY KEY, status TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', proven_since TEXT, checked_at TEXT NOT NULL)`. Alamat Cloudflare untuk uji = alamat pertama `haproxycfg.CloudflareCIDRs` ditambah satu (`173.245.48.1`). Kontrol dikirim sekali per frontend per putaran; bila gagal, target tidak dikirim ke frontend itu. Satu `sync.Mutex` membuat `TestOne` dan `Round` bergantian. `Round` berhenti setelah 5 menit; sisanya giliran putaran berikutnya.
- [ ] **Step 4:** Jalankan lagi → PASS.
- [ ] **Step 5:** Commit `feat: store block proofs and test the blocklist`.

### Task 5: Putusan di halaman IP Diblok, Pusat Keamanan, dan API

**Files:** Modify `internal/blocked/blocked.go`, `internal/web/blocked.go`, `internal/web/labels.go`, `internal/web/funcs.go`, `cmd/haproxy-gui/templates/blocked.html`, `secops.html`; test di `internal/blocked/blocked_test.go`, `internal/web/api_v1_blocked_test.go`, `labels_test.go`, `cmd/haproxy-gui/templates_test.go`

**Interfaces:**
- Consumes: `store.BlockProof`, `blockproof.Key`, `haproxycfg.ProbeStates`
- Produces:
  - `blocked.Deps.Proofs interface{ ListBlockProofs() (map[string]store.BlockProof, error) }`
  - `blocked.Entry` tambah `ProofStatus string` (`json:"proof_status,omitempty"`), `ProofDetail string` (`json:"proof_detail,omitempty"`), `ProofCheckedAt *time.Time` (`json:"proof_checked_at,omitempty"`)
  - `func blockStatusLabel(e blocked.Entry) string`, terdaftar sebagai fungsi template `blockStatus`
  - `BlockedPage` tambah `Config ConfigStore` dan `FirewallSync func() bool`

- [ ] **Step 1: Tulis tes gagal.**
  - `TestCollect_ProofDecidesEnforced`: dengan `Proofs`, entri blocklist atau policy punya `Enforced == (ProofStatus == "proven")`; target `::ffff:1.2.3.4` menemukan putusan `1.2.3.4`; entri WAF yang memblokir tetap `Enforced` walau tanpa putusan; `Proofs == nil` tetap seperti sekarang.
  - `TestBlockStatusLabel`: `proven` "Terbukti ditolak", `leak` "Bocor", `allowlisted` "Dikalahkan allowlist", `not_installed` "Belum dipasang", `unknown` "Belum bisa diuji", blocklist atau policy tanpa putusan "Belum diuji", deteksi saja "terdeteksi, belum ditolak", WAF memblokir "ditolak".
  - `TestBlockedCSV`: kolom `proof_status` dan `proof_checked_at` ada di akhir, kolom lama tidak bergeser.
  - Template: ringkasan "1 terbukti, 1 bocor"; detail bocor tampil sebagai teks yang di-escape; tombol "Pasang uji blokir" hanya untuk `CapManageConfig`, dan `disabled` dengan alasan bila blok blocklist belum ada; tombol "Uji sekarang" hanya untuk `CapRuntimeControl`; kalimat firewall hanya bila `FirewallSync` true; notice diawali "Gagal" memakai `notice-bad`.
- [ ] **Step 2:** `bash scripts/gotest.sh ./internal/blocked/ ./internal/web/ ./cmd/haproxy-gui/` → FAIL.
- [ ] **Step 3: Implementasi.** Kolom **Terbukti** berisi label (kode asli di `title`), detail, dan umur uji terakhir (`age`). Ringkasan melewati angka nol. Tabel "Dari jebakan, cluster..." di `secops.html` memakai `blockStatus` juga. Halaman menampilkan notice lewat `takeFlash`. Kalimat firewall: "Host ini juga bisa membuang paket di firewall sebelum mencapai HAProxy, jadi hitungan ditolak bisa 0 walau blokir bekerja."
- [ ] **Step 4:** Jalankan lagi → PASS, termasuk `TestTemplates_NoNewInlineStyle`.
- [ ] **Step 5:** Commit `feat: show whether each block is proven`.

### Task 6: Tombol pasang dan uji, lalu rilis A1

**Files:** Create `internal/web/blockproof_actions.go`, `blockproof_actions_test.go`; modify `internal/web/policy.go` (`policyReturnTarget`), `cmd/haproxy-gui/routes.go`, `main.go`

**Interfaces:**
- Consumes: `PoolService.applyConfig`, `redirectPolicy`, `BlocklistFrontends`, `Prover.TestOne`, `Prover.Round`
- Produces: `type ProbeInstall struct{ *PoolService; After func() }` dan `type ProbeRun struct{ Prover BlockProver; Targets func() ([]string, error); Audit AuditRecorder }`

- [ ] **Step 1: Tulis tes gagal.**
  - `ProbeInstall`: memasang; form `action=remove` melepas; sudah terpasang → pesan "sudah terpasang" tanpa apply; blocklist belum dipasang → "Gagal: ..." tanpa apply; apply gagal → pesan menyebut konfigurasi dikembalikan dan `After` tidak dipanggil.
  - `ProbeRun`: `target` yang ada di blocklist diuji langsung dan hasilnya jadi notice; `target` di luar blocklist → "Gagal: target tidak ada di blocklist" tanpa uji; tanpa `target` → uji semua di latar belakang, notice "Uji berjalan. Muat ulang halaman ini sebentar lagi."; satu catatan audit `blocklist.probe` per permintaan yang diterima.
  - `policyReturnTarget("/security/blocked")` diterima; `/security/blocked.evil` dan `//evil` tetap menjadi `/policy`.
- [ ] **Step 2:** `bash scripts/gotest.sh ./internal/web/` → FAIL.
- [ ] **Step 3: Implementasi dan pasang di `routes.go`/`main.go`.** Audit pemasangan: `blocklist.probe_install` dan `blocklist.probe_remove`. `After` memicu satu `Round(ctx, 200)` di latar belakang. `Targets` = `blocked.ParseBlocklist` atas isi file `blocklistPath`. `Proofs: d.store` masuk ke `blockedDeps`. `FirewallSync` memeriksa `/usr/local/sbin/haproxy-gui-fwsync`.
- [ ] **Step 4:** `bash scripts/gotest.sh` (seluruh repo), `bash scripts/test_haproxy.sh 2.8`, `bash scripts/test_haproxy.sh 3.4` → semua PASS.
- [ ] **Step 5:** Commit `feat: install and run the block probe from the GUI`.
- [ ] **Step 6: Rilis A1** dengan `bash release.sh`. Pengguna memasang di server 2 lewat `deploy/apply-release.sh`, menekan "Pasang uji blokir", lalu "Uji sekarang". Harapan: target blocklist "Terbukti ditolak", dan `ls -l /var/lib/haproxy/gui-probe-*.sock` menunjukkan `srw-rw---- root haproxy`. Server 1 menyusul setelah server 2 bersih.

---

# Rilis A2

### Task 7: Uji otomatis dan alert

**Files:** Modify `internal/blockproof/prover.go`, `prover_test.go`, `internal/policy/executor.go`, `policy_test.go`, `internal/web/acl.go`, `acl_test.go`, `internal/web/labels.go`, `cmd/haproxy-gui/main.go`, `routes.go`

**Interfaces:**
- Produces:
  - `Prover.Raise func(rule, severity, subject, message string)` (diisi `hub.Raise`)
  - `func (p *Prover) Run(ctx context.Context, every time.Duration)`
  - `func (p *Prover) Changed(target string, added bool)`: tidak pernah menunggu
  - `HAProxyExecutor.BlocklistChanged` dan `AclHandler.BlocklistChanged`, keduanya `func(target string, added bool)`, boleh nil

- [ ] **Step 1: Tulis tes gagal.**
  - `TestAlert_OncePerTransition`: `leak`, `leak` → satu alert (`block:leak`, `critical`); lalu `proven`, `leak` → alert kedua. Prover baru dengan store yang sama tidak mengirim ulang.
  - `TestAlert_UnknownIsSilent`: `proven`, `unknown`, `proven` → nol alert.
  - `TestAlert_ManyLeaksAreOne`: 6 target baru bocor dalam satu putaran → satu alert dengan pesan memuat `6 target`; 5 target → lima alert.
  - `TestChanged_NeverBlocks`: 1000 panggilan tanpa `Run` selesai di bawah 1 detik.
  - `TestChanged_RemovedForgets`: `Changed(ip, false)` menghapus baris `ip`.
  - Executor: `BlockIP` yang berhasil memanggil `BlocklistChanged(ip, true)`, juga bila IP sudah ada di file; yang gagal di runtime tidak memanggil; `UnblockIP` memanggil dengan `false`.
  - ACL: tambah dan hapus di `blocklist_ip.lst` memanggil hook; di `allowlist_ip.lst` tidak.
- [ ] **Step 2:** `bash scripts/gotest.sh ./internal/blockproof/ ./internal/policy/ ./internal/web/` → FAIL.
- [ ] **Step 3: Implementasi.** `Changed` menaruh pekerjaan di channel berkapasitas 256 yang dibaca `Run`; bila penuh, target dilewati dan diuji putaran berikutnya. `Run` memulai putaran pertama setelah 30 detik, lalu tiap `every`. `main.go` memanggil `go prover.Run(retentionCtx, 10*time.Minute)`. Label aturan `block:leak`: "Blokir bocor". `AclHandler` mengenali blocklist dari field baru `MapFile.IsBlocklist`.
- [ ] **Step 4:** Jalankan lagi → PASS.
- [ ] **Step 5:** Commit `feat: test blocks automatically and alert on leaks`.

### Task 8: Bukti dari log, lalu rilis A2

**Files:** Create `internal/haproxylog/served.go`, `served_test.go`; modify `internal/blockproof/prover.go`, `prover_test.go`, `cmd/haproxy-gui/main.go`

**Interfaces:**
- Produces: `func ServedSince(path string, since map[netip.Prefix]time.Time, skipFrontend string) (map[netip.Prefix]Line, error)`: baris terbaru per target yang waktunya setelah `since[target]` dan `Server` bukan `<NOSRV>`; dan `Prover.LogPath string` (kosong = lewati)

- [ ] **Step 1: Tulis tes gagal.**
  - `ServedSince`: baris dilayani setelah batas ditemukan; sebelum batas, `<NOSRV>` 403, redirect 301 `<NOSRV>`, dan frontend `https_gui_in~` diabaikan; target CIDR cocok; klien `::ffff:1.2.3.4` cocok dengan `1.2.3.4/32`; file tidak ada → error.
  - Prover: target `proven` dengan `ProvenSince` 10 menit lalu dan request dilayani 5 menit lalu → `leak`, detail memuat waktu, host, dan path, dan `ProvenSince` tidak berubah; request 3 detik setelah `ProvenSince` diabaikan; request 61 menit lalu diabaikan walau `ProvenSince` lebih lama; log tidak terbaca → status uji aktif tetap dipakai.
- [ ] **Step 2:** `bash scripts/gotest.sh ./internal/haproxylog/ ./internal/blockproof/` → FAIL.
- [ ] **Step 3: Implementasi.** `skipFrontend` dibandingkan setelah akhiran `~` (penanda TLS) dibuang. Alamat klien dipotong dari teks sebelum ` [` dan dicocokkan lebih dulu; `parseLine` hanya dipanggil untuk baris yang cocok, supaya log puluhan MB tidak menghabiskan `CPUQuota=50%`. Batas per target = nilai terbaru dari `ProvenSince + 5 detik` dan `Now - 1 jam`. Log dibaca sekali per putaran, bukan per target.
- [ ] **Step 4:** `bash scripts/gotest.sh` (seluruh repo) dan `bash scripts/test_haproxy.sh` untuk 2.8 dan 3.4 → semua PASS.
- [ ] **Step 5:** Commit `feat: flag blocked addresses that still reach a server`.
- [ ] **Step 6: Rilis A2** dengan alur yang sama seperti A1: server 2, lalu server 1. Setelah 10 menit, waktu uji di halaman IP Diblok maju sendiri dan tidak ada baris `gui-probe.invalid` di `/var/log/haproxy.log`.
