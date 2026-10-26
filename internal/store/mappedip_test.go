package store

import (
	"testing"
	"time"
)

func TestMigrateMappedIPs_RewritesToPlainIPv4(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Now()
	for _, ip := range []string{"::ffff:18.141.238.237", "::ffff:198.51.100.7", "198.51.100.7", "2001:db8::1"} {
		if err := s.UpsertIPRisk(IPRisk{IP: ip, Score: 10, State: "watch", FirstSeen: now, LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpsertIPIntel(IPIntel{IP: "::ffff:18.141.238.237", AbuseScore: 5, Country: "SG", CheckedAt: now}); err != nil {
		t.Fatal(err)
	}
	id, _, err := s.UpsertSecurityEvent(SecurityEvent{
		Fingerprint: "brute_force|::ffff:18.141.238.237|1700000000", Rule: "brute_force", Severity: "high",
		SubjectType: "ip", Subject: "::ffff:18.141.238.237", FirstSeen: now, LastSeen: now, Count: 3,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.migrateMappedIPs(); err != nil {
		t.Fatal(err)
	}

	if _, err := s.GetIPRisk("18.141.238.237"); err != nil {
		t.Errorf("risk for the plain address: %v", err)
	}
	if _, err := s.GetIPRisk("::ffff:198.51.100.7"); err != ErrNotFound {
		t.Errorf("mapped duplicate of an existing plain row should be gone, got err=%v", err)
	}
	if _, err := s.GetIPRisk("2001:db8::1"); err != nil {
		t.Errorf("real IPv6 must be untouched: %v", err)
	}
	if in, err := s.GetIPIntel("18.141.238.237"); err != nil || in.Country != "SG" {
		t.Errorf("intel = %+v, %v; want the SG row under the plain address", in, err)
	}
	ev, err := s.GetSecurityEvent(id)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Subject != "18.141.238.237" || ev.Fingerprint != "brute_force|18.141.238.237|1700000000" {
		t.Errorf("event subject=%q fingerprint=%q, want plain IPv4 in both", ev.Subject, ev.Fingerprint)
	}
}
