package web

import "testing"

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
