package haproxylog

import "testing"

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"OMS.cni.net.id:443": "oms.cni.net.id", "a.id": "a.id", " A.ID. ": "a.id",
		"[2001:db8::1]:443": "2001:db8::1", "": "",
	} {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}
