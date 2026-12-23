package web

import (
	"fmt"
	"strings"
	"time"

	"haproxy-gui/internal/blocked"
	"haproxy-gui/internal/blockproof"
)

// The labels below turn the codes the engines store ("executed", "high",
// "brute_force", "MAINT") into words a person reads. An unknown code is
// returned as it is, so a new code shows up raw instead of blank. Pages keep
// the raw code in a title attribute for whoever needs it.

var statusLabels = map[string]string{
	// policy actions
	"pending": "Menunggu keputusan", "shadow": "Uji coba (tidak dijalankan)",
	"executed": "Dijalankan", "failed": "Gagal", "rejected": "Ditolak",
	"expired": "Berakhir", "lapsed": "Tidak diputuskan", "reverted": "Dibatalkan",
	// incidents
	"open": "Terbuka", "investigating": "Diselidiki", "mitigated": "Teratasi sementara", "resolved": "Selesai",
	// security events and alerts
	"acknowledged": "Sudah ditinjau", "dismissed": "Diabaikan", "escalated": "Dieskalasi",
	"active": "Aktif", "acked": "Sudah ditangani",
}

var severityLabels = map[string]string{"critical": "Kritis", "high": "Tinggi", "medium": "Sedang", "low": "Rendah", "info": "Info"}

var ruleLabels = map[string]string{
	"brute_force": "Brute force", "rate_anomaly": "Lonjakan permintaan", "path_scan": "Pemindaian path",
	"sensitive_probe": "Probing file sensitif", "http_abuse": "Penyalahgunaan HTTP",
	"backend_abuse": "Gangguan ke server", "rate_limited": "Kena batas laju",
	"threat_intel": "Ada di daftar ancaman", "known_bad_ip": "IP bereputasi buruk",
	"traffic_anomaly": "Trafik tidak biasa", "waf_block": "Skor WAF melewati batas", "block:leak": "Blokir bocor",
}

var riskLabels = map[string]string{"high_risk": "Risiko tinggi", "suspicious": "Mencurigakan", "watch": "Dipantau", "normal": "Normal"}

var actionLabels = map[string]string{"block_ip": "Blokir IP", "drain_server": "Kosongkan server"}

var serverStateLabels = map[string]string{
	"UP": "Aktif", "DOWN": "Mati", "MAINT": "Perawatan", "DRAIN": "Dikosongkan",
	"NOLB": "Tidak menerima trafik", "STOP": "Berhenti", "OPEN": "Terbuka", "FULL": "Penuh",
}

var sourceLabels = map[string]string{
	"rule:cti_critical": "Otomatis: daftar ancaman",
	"auto:threat_intel": "Otomatis: daftar ancaman", // actions recorded before the rule: prefix
}

var proofLabels = map[string]string{
	blockproof.Proven: "Terbukti ditolak", blockproof.Leak: "Bocor", blockproof.Allowlisted: "Dikalahkan allowlist",
	blockproof.NotInstalled: "Belum dipasang", blockproof.Unknown: "Belum bisa diuji", "": "Belum diuji",
}

// blockStatusLabel says whether a target is really refused. Only a proven
// block, or a WAF verdict whose deny rule is on, reads as refused.
func blockStatusLabel(e blocked.Entry) string {
	switch {
	case e.Blocked():
		return label(proofLabels, e.ProofStatus)
	case e.Enforced:
		return "ditolak"
	}
	return "terdeteksi, belum ditolak"
}

// blockStatusClass is the pill colour that goes with blockStatusLabel.
func blockStatusClass(e blocked.Entry) string {
	switch {
	case e.Enforced:
		return "ok"
	case e.ProofStatus == blockproof.Leak:
		return "bad"
	}
	return "warn"
}

// proofSummary counts the blocked targets by verdict, leaving out
// the zeros: "12 terbukti, 1 bocor".
func proofSummary(entries []blocked.Entry) string {
	n := map[string]int{}
	for _, e := range entries {
		if e.Blocked() {
			n[e.ProofStatus]++
		}
	}
	var parts []string
	for _, p := range []struct{ status, word string }{
		{blockproof.Proven, "terbukti"}, {blockproof.Leak, "bocor"}, {blockproof.NotInstalled, "belum dipasang"},
		{blockproof.Allowlisted, "dikalahkan allowlist"}, {blockproof.Unknown, "belum bisa diuji"}, {"", "belum diuji"},
	} {
		if n[p.status] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n[p.status], p.word))
		}
	}
	return strings.Join(parts, ", ")
}

// ageLabel says how long ago t was, in words ("3 hari lalu").
func ageLabel(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "baru saja"
	case d < time.Hour:
		return fmt.Sprintf("%d menit lalu", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d jam lalu", int(d.Hours()))
	}
	return fmt.Sprintf("%d hari lalu", int(d.Hours()/24))
}

// ttlLabel renders a duration in seconds as "1 jam", "30 menit" or "2 hari".
func ttlLabel(sec int) string {
	switch {
	case sec <= 0:
		return "permanen"
	case sec%86400 == 0:
		return fmt.Sprintf("%d hari", sec/86400)
	case sec%3600 == 0:
		return fmt.Sprintf("%d jam", sec/3600)
	case sec >= 60:
		return fmt.Sprintf("%d menit", sec/60)
	}
	return fmt.Sprintf("%d detik", sec)
}

func label(m map[string]string, code string) string {
	if v, ok := m[code]; ok {
		return v
	}
	return code
}

var modeLabels = map[string]string{"off": "Mati", "shadow": "Catat saja", "propose": "Minta persetujuan", "auto": "Jalankan otomatis"}

// modeLabel takes a policy.Mode or a plain string, whichever the template has.
func modeLabel(m any) string { return label(modeLabels, fmt.Sprint(m)) }

func statusLabel(s string) string   { return label(statusLabels, s) }
func severityLabel(s string) string { return label(severityLabels, s) }
func ruleLabel(s string) string     { return label(ruleLabels, s) }
func riskLabel(s string) string     { return label(riskLabels, s) }
func actionLabel(s string) string   { return label(actionLabels, s) }

// srvState labels a HAProxy server state; "MAINT (via ...)" style suffixes
// keep their first word.
func srvState(s string) string {
	if v, ok := serverStateLabels[strings.ToUpper(strings.Fields(s + " x")[0])]; ok {
		return v
	}
	return s
}

// sourceLabel names who or what proposed an action: a known automation, the
// person's address for "ui:<email>", else the code as is.
func sourceLabel(s string) string {
	if v, ok := sourceLabels[s]; ok {
		return v
	}
	if e, ok := strings.CutPrefix(s, "ui:"); ok {
		return e
	}
	return s
}
