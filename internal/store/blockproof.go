package store

import (
	"database/sql"
	"fmt"
	"time"
)

// BlockProof is the latest test of one blocklist target. ProvenSince starts
// the current unbroken stretch in which the test found it refused.
type BlockProof struct {
	Target      string
	Status      string
	Detail      string
	ProvenSince *time.Time
	CheckedAt   time.Time
}

// UpsertBlockProof stores p, replacing the earlier test of the same target.
func (s *Store) UpsertBlockProof(p BlockProof) error {
	_, err := s.db.Exec(`INSERT INTO block_proofs (target, status, detail, proven_since, checked_at) VALUES (?,?,?,?,?)
		ON CONFLICT(target) DO UPDATE SET status=excluded.status, detail=excluded.detail,
			proven_since=excluded.proven_since, checked_at=excluded.checked_at`,
		p.Target, p.Status, p.Detail, fmtTP(p.ProvenSince), fmtT(p.CheckedAt))
	if err != nil {
		return fmt.Errorf("save block proof: %w", err)
	}
	return nil
}

// ListBlockProofs returns every stored test by target.
func (s *Store) ListBlockProofs() (map[string]BlockProof, error) {
	rows, err := s.db.Query(`SELECT target, status, detail, proven_since, checked_at FROM block_proofs`)
	if err != nil {
		return nil, fmt.Errorf("list block proofs: %w", err)
	}
	defer rows.Close()
	out := map[string]BlockProof{}
	for rows.Next() {
		var p BlockProof
		var since sql.NullString
		var checked string
		if err := rows.Scan(&p.Target, &p.Status, &p.Detail, &since, &checked); err != nil {
			return nil, err
		}
		p.CheckedAt, _ = time.Parse(timeLayout, checked)
		if t, err := time.Parse(timeLayout, since.String); since.Valid && err == nil {
			p.ProvenSince = &t
		}
		out[p.Target] = p
	}
	return out, rows.Err()
}

// DeleteBlockProof forgets one target.
func (s *Store) DeleteBlockProof(target string) error {
	if _, err := s.db.Exec(`DELETE FROM block_proofs WHERE target = ?`, target); err != nil {
		return fmt.Errorf("delete block proof: %w", err)
	}
	return nil
}

// KeepBlockProofs forgets every target that is not in targets.
func (s *Store) KeepBlockProofs(targets []string) error {
	stored, err := s.ListBlockProofs()
	if err != nil {
		return err
	}
	for _, t := range targets {
		delete(stored, t)
	}
	for t := range stored {
		if err := s.DeleteBlockProof(t); err != nil {
			return err
		}
	}
	return nil
}
