package store

import (
	"errors"
	"time"
)

type Alert struct {
	ID        int64
	Rule      string
	Severity  string
	Subject   string
	Message   string
	Status    string // active, acked, resolved
	CreatedAt time.Time
	AckedAt   *time.Time
	AckedBy   string

	// Links to what the alert is about; 0 means none.
	EventID        int64
	PolicyActionID int64
	IncidentID     int64
	// Fingerprint makes UpsertAlert raise an alert once per thing; empty
	// for alerts that may repeat.
	Fingerprint string
}

func (s *Store) CreateAlert(rule, severity, subject, message string) (Alert, error) {
	a, _, err := s.UpsertAlert(Alert{Rule: rule, Severity: severity, Subject: subject, Message: message})
	return a, err
}

func (s *Store) ListAlerts() ([]Alert, error) {
	return s.queryAlerts(`ORDER BY id DESC`)
}

// ListActiveAlerts returns the newest limit alerts nobody has handled. The
// table grows without bound and every page asks, so the query does the
// filtering, in the order of the (status, created_at) index.
func (s *Store) ListActiveAlerts(limit int) ([]Alert, error) {
	return s.queryAlerts(`WHERE status = 'active' ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
}

// CountActiveAlerts is how many alerts nobody has handled, past any list limit.
func (s *Store) CountActiveAlerts() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM alerts WHERE status = 'active'`).Scan(&n)
	return n, err
}

// queryAlerts selects alerts with the given WHERE/ORDER tail.
func (s *Store) queryAlerts(tail string, args ...any) ([]Alert, error) {
	rows, err := s.db.Query(`SELECT id, rule, severity, subject, message, status, created_at, COALESCE(acked_at,''), COALESCE(acked_by,''),
		COALESCE(event_id,0), COALESCE(policy_action_id,0), COALESCE(incident_id,0), COALESCE(fingerprint,'') FROM alerts `+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Alert
	for rows.Next() {
		var a Alert
		var createdStr, ackedStr string
		if err := rows.Scan(&a.ID, &a.Rule, &a.Severity, &a.Subject, &a.Message, &a.Status, &createdStr, &ackedStr, &a.AckedBy,
			&a.EventID, &a.PolicyActionID, &a.IncidentID, &a.Fingerprint); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		if ackedStr != "" {
			t, _ := time.Parse(time.RFC3339, ackedStr)
			a.AckedAt = &t
		}
		list = append(list, a)
	}
	return list, rows.Err()
}

func (s *Store) AckAlert(id int64, userEmail string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(`UPDATE alerts SET status = 'acked', acked_at = ?, acked_by = ? WHERE id = ?`, nowStr, userEmail, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("alert not found")
	}
	return nil
}
