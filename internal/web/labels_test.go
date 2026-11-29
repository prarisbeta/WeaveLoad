package web

import (
	"testing"

	"haproxy-gui/internal/store"
)

func TestLabels_KnownAndUnknownCodes(t *testing.T) {
	cases := []struct{ got, want string }{
		{statusLabel("executed"), "Dijalankan"},
		{statusLabel("lapsed"), "Tidak diputuskan"},
		{statusLabel("brand_new"), "brand_new"},
		{severityLabel("critical"), "Kritis"},
		{ruleLabel("brute_force"), "Brute force"},
		{ruleLabel("x"), "x"},
		{riskLabel("high_risk"), "Risiko tinggi"},
		{actionLabel("block_ip"), "Blokir IP"},
		{srvState("MAINT"), "Perawatan"},
		{srvState("maint (via x)"), "Perawatan"},
		{srvState(""), ""},
		{srvState("WEIRD"), "WEIRD"},
		{sourceLabel("ui:a@b.id"), "a@b.id"},
		{sourceLabel("auto:threat_intel"), "Otomatis: daftar ancaman"},
		{sourceLabel("scheduler"), "scheduler"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

func TestTTLAndModeLabels(t *testing.T) {
	cases := []struct{ got, want string }{
		{ttlLabel(3600), "1 jam"}, {ttlLabel(1800), "30 menit"}, {ttlLabel(172800), "2 hari"},
		{ttlLabel(0), "permanen"}, {ttlLabel(30), "30 detik"},
		{modeLabel("propose"), "Minta persetujuan"}, {modeLabel("weird"), "weird"},
		{bulkSummary("approve", 12, 0, ""), "12 usulan disetujui."},
		{bulkSummary("reject", 3, 1, "x"), "3 usulan ditolak, 1 gagal (x)."},
		{bulkSummary("approve", 0, 5, "kill switch is on"), "Gagal: tidak ada usulan yang disetujui (kill switch sedang aktif)."},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

func TestHistoryOnlyDropsPendingAndCaps(t *testing.T) {
	in := []store.PolicyAction{{ID: 1, Status: "pending"}, {ID: 2, Status: "executed"}, {ID: 3, Status: "lapsed"}, {ID: 4, Status: "failed"}}
	got := historyOnly(in, 2)
	if len(got) != 2 || got[0].ID != 2 || got[1].ID != 3 {
		t.Errorf("historyOnly = %+v", got)
	}
}
