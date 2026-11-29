package web

import "strings"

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
	"traffic_anomaly": "Trafik tidak biasa", "waf_block": "Diblokir WAF",
}

var riskLabels = map[string]string{"high_risk": "Risiko tinggi", "suspicious": "Mencurigakan", "watch": "Dipantau", "normal": "Normal"}

var actionLabels = map[string]string{"block_ip": "Blokir IP", "drain_server": "Kosongkan server"}

var serverStateLabels = map[string]string{
	"UP": "Aktif", "DOWN": "Mati", "MAINT": "Perawatan", "DRAIN": "Dikosongkan",
	"NOLB": "Tidak menerima trafik", "STOP": "Berhenti", "OPEN": "Terbuka", "FULL": "Penuh",
}

var sourceLabels = map[string]string{"auto:threat_intel": "Otomatis: daftar ancaman"}

func label(m map[string]string, code string) string {
	if v, ok := m[code]; ok {
		return v
	}
	return code
}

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
