package store

import "fmt"

// migrateMappedIPs rewrites IPv4-mapped IPv6 addresses ("::ffff:1.2.3.4")
// stored before the log reader started writing them as plain IPv4. Rows
// whose plain form already exists keep the plain row: in ip_risk and
// ip_intel the mapped duplicate is dropped, and a security event whose
// rewritten fingerprint would collide keeps its fingerprint and only gets
// its subject rewritten. Policy actions are left alone, since an executed
// block must be reverted with the exact key it was added to the map with.
// It runs on every start and is a no-op once nothing is left to rewrite.
func (s *Store) migrateMappedIPs() error {
	const mapped = `LIKE '::ffff:%.%'`
	stmts := []string{
		`UPDATE OR IGNORE ip_risk SET ip = substr(ip, 8) WHERE ip ` + mapped,
		`DELETE FROM ip_risk WHERE ip ` + mapped,
		`UPDATE OR IGNORE ip_intel SET ip = substr(ip, 8) WHERE ip ` + mapped,
		`DELETE FROM ip_intel WHERE ip ` + mapped,
		`UPDATE OR IGNORE security_events
			SET fingerprint = replace(fingerprint, '|' || subject || '|', '|' || substr(subject, 8) || '|'),
			    subject = substr(subject, 8)
			WHERE subject_type = 'ip' AND subject ` + mapped,
		`UPDATE security_events SET subject = substr(subject, 8) WHERE subject_type = 'ip' AND subject ` + mapped,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("rewrite IPv4-mapped addresses: %w", err)
		}
	}
	return nil
}
