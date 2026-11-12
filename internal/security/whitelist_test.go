package security

import (
	"testing"

	"haproxy-gui/internal/store"
)

type memKV map[string]string

func (m memKV) GetSetting(k string) (string, error) {
	v, ok := m[k]
	if !ok {
		return "", store.ErrNotFound
	}
	return v, nil
}
func (m memKV) SetSetting(k, v string) error { m[k] = v; return nil }

func TestWhitelist_MatchesIPAndCIDR(t *testing.T) {
	w := NewWhitelist(memKV{})
	if err := w.Save([]string{"203.0.113.7", "10.0.0.0/8", "203.0.113.7"}); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"203.0.113.7": true, "::ffff:203.0.113.7": true, "10.9.8.7": true, "203.0.113.8": false, "junk": false} {
		if got := w.Contains(ip); got != want {
			t.Errorf("Contains(%q) = %v, want %v", ip, got, want)
		}
	}
	if n := len(w.Entries()); n != 2 {
		t.Errorf("entries = %d, want 2 (duplicate dropped)", n)
	}
}

func TestWhitelist_RejectsBadAndTooWide(t *testing.T) {
	kv := memKV{}
	w := NewWhitelist(kv)
	for _, bad := range []string{"not-an-ip", "1.2.3.4/99", "0.0.0.0/0", "::/0"} {
		if err := w.Save([]string{"192.0.2.1", bad}); err == nil {
			t.Errorf("Save with %q succeeded", bad)
		}
	}
	if len(kv) != 0 || w.Contains("192.0.2.1") {
		t.Error("a rejected list must change nothing")
	}
}

func TestWhitelist_PersistsAndNilSafe(t *testing.T) {
	kv := memKV{}
	if err := NewWhitelist(kv).Save([]string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	w2 := NewWhitelist(kv)
	if err := w2.Load(); err != nil || !w2.Contains("192.0.2.50") {
		t.Fatalf("reload failed: %v", err)
	}
	var nilWL *Whitelist
	if nilWL.Contains("192.0.2.50") || nilWL.Entries() != nil {
		t.Error("nil whitelist must match nothing")
	}
}

func TestRunner_DropWhitelisted(t *testing.T) {
	w := NewWhitelist(memKV{})
	_ = w.Save([]string{"192.0.2.9"})
	r := &Runner{Whitelist: w}
	got := r.dropWhitelisted([]Detection{
		{SubjectType: SubjectIP, Subject: "192.0.2.9"},
		{SubjectType: SubjectIP, Subject: "192.0.2.10"},
		{SubjectType: SubjectBackend, Subject: "192.0.2.9"},
	})
	if len(got) != 2 || got[0].Subject != "192.0.2.10" {
		t.Errorf("got %+v", got)
	}
}
