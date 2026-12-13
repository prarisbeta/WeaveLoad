package signals

import (
	"testing"
	"time"

	"haproxy-gui/internal/notify"
	"haproxy-gui/internal/store"
)

type captureNotice struct{ got []notify.Notice }

func (c *captureNotice) Notify(n notify.Notice) { c.got = append(c.got, n) }

func TestSecurityEvent_NoticeCarriesPoolFrontendAndKind(t *testing.T) {
	st, hub, _ := newHub(t)
	cn := &captureNotice{}
	hub.Notifier = cn
	now := time.Now()
	ev := store.SecurityEvent{
		Fingerprint: "fp-pool", Rule: "threat_intel", Severity: "critical", SubjectType: "ip", Subject: "95.137.214.235",
		Pool: "https_platinum", FirstSeen: now, LastSeen: now, Count: 1,
		Evidence: map[string]any{"frontend": "https_in", "host": "platinum.net.id"},
	}
	id, _, err := st.UpsertSecurityEvent(ev)
	if err != nil {
		t.Fatal(err)
	}
	ev.ID = id
	hub.SecurityEvent(ev)
	if len(cn.got) != 1 {
		t.Fatalf("got %d notices, want 1", len(cn.got))
	}
	n := cn.got[0]
	if n.Pool != "https_platinum" || n.Frontend != "https_in" || n.Kind != "threat_intel" || n.Host != "platinum.net.id" {
		t.Errorf("notice = %+v, want pool, frontend, host and kind filled", n)
	}
}
