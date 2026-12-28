package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Caps on what one client can make the rollup grow by. Values past them are
// summed as RollupOther, so totals stay exact.
const (
	RollupOther       = "lainnya"
	rollupListValues  = 200  // values per hour, site and list
	rollupSites       = 200  // sites per hour
	rollupEventGroups = 2000 // event groups per hour; further groups are not kept
)

// RollupCount is the requests of one 5-minute bucket.
type RollupCount struct {
	Bucket               time.Time
	Site, Layer, Outcome string
	N                    int
}

// RollupTop is one value of an hourly top list.
type RollupTop struct {
	Hour                             time.Time
	Site, Dim, Value, Outcome, Layer string
	N                                int
}

// RollupEvent is a group of refused or flagged requests.
type RollupEvent struct {
	Bucket, Last                   time.Time
	Site, IP, Layer, Path, Outcome string
	Country, Network               string
	N                              int
}

// RollupBatch is what one read of the log adds.
type RollupBatch struct {
	Known  []string // domains from the maps, which the per-hour cap never folds
	Counts []RollupCount
	Top    []RollupTop
	Events []RollupEvent
}

// RollupState is where the collector stopped reading.
type RollupState struct {
	FileID     string
	Offset     int64
	MarksSince time.Time // zero until a marked line was read
}

// RollupQuery filters the rollup. Zero fields do not filter; From and To are
// inclusive and exclusive. Path matches a substring.
type RollupQuery struct {
	From, To                                         time.Time
	Site, Layer, Outcome, IP, Path, Country, Network string
}

// TopValue is one line of a top list.
type TopValue struct {
	Value string
	N     int
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// where builds the condition on the time column and the given columns.
func (q RollupQuery) where(timeCol string, cols ...string) (string, []any) {
	cond, args := []string{"1=1"}, []any{}
	if !q.From.IsZero() {
		cond, args = append(cond, timeCol+" >= ?"), append(args, q.From.Unix())
	}
	if !q.To.IsZero() {
		cond, args = append(cond, timeCol+" < ?"), append(args, q.To.Unix())
	}
	value := map[string]string{"site": q.Site, "layer": q.Layer, "outcome": q.Outcome, "ip": q.IP, "country": q.Country, "network": q.Network}
	for _, c := range cols {
		switch {
		case c == "path" && q.Path != "":
			cond, args = append(cond, "instr(path, ?) > 0"), append(args, q.Path)
		case c != "path" && value[c] != "":
			cond, args = append(cond, c+" = ?"), append(args, value[c])
		}
	}
	return strings.Join(cond, " AND "), args
}

// RollupState returns the saved read position, zero before the first save.
func (s *Store) RollupState() (RollupState, error) {
	var st RollupState
	var marks int64
	err := s.db.QueryRow(`SELECT file_id, read_offset, marks_since FROM rollup_state WHERE id = 1`).Scan(&st.FileID, &st.Offset, &marks)
	if errors.Is(err, sql.ErrNoRows) {
		return RollupState{}, nil
	}
	if err != nil {
		return RollupState{}, fmt.Errorf("rollup state: %w", err)
	}
	if marks > 0 {
		st.MarksSince = time.Unix(marks, 0)
	}
	return st, nil
}

// SaveRollup adds a batch and moves the read position in one transaction, so
// a line is never counted twice.
func (s *Store) SaveRollup(b RollupBatch, st RollupState) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("save rollup: %w", err)
	}
	defer tx.Rollback()

	// capped keeps at most max distinct values per scope.
	seen := map[string]map[string]bool{}
	capped := func(scope, value string, max int, load string, args ...any) (string, error) {
		have := seen[scope]
		if have == nil {
			have = map[string]bool{}
			rows, err := tx.Query(load, args...)
			if err != nil {
				return "", err
			}
			defer rows.Close()
			for rows.Next() {
				var v string
				if err := rows.Scan(&v); err != nil {
					return "", err
				}
				have[v] = true
			}
			if err := rows.Err(); err != nil {
				return "", err
			}
			seen[scope] = have
		}
		if !have[value] && len(have) >= max {
			return RollupOther, nil
		}
		have[value] = true
		return value, nil
	}
	site := func(t time.Time, v string) (string, error) {
		if slices.Contains(b.Known, v) {
			return v, nil
		}
		h := t.Truncate(time.Hour).Unix()
		return capped(fmt.Sprintf("s/%d", h), v, rollupSites, `SELECT DISTINCT site FROM rollup_counts WHERE bucket >= ? AND bucket < ?`, h, h+3600)
	}

	for _, c := range b.Counts {
		name, err := site(c.Bucket, c.Site)
		if err != nil {
			return fmt.Errorf("save rollup: %w", err)
		}
		if _, err := tx.Exec(`INSERT INTO rollup_counts (bucket, site, layer, outcome, n) VALUES (?,?,?,?,?)
			ON CONFLICT DO UPDATE SET n = n + excluded.n`, c.Bucket.Unix(), name, c.Layer, c.Outcome, c.N); err != nil {
			return fmt.Errorf("save rollup counts: %w", err)
		}
	}
	// Biggest first, so the cap folds the smallest. Each outcome has its own
	// room: passed traffic must not push out the refused addresses.
	top := slices.Clone(b.Top)
	slices.SortStableFunc(top, func(x, y RollupTop) int { return y.N - x.N })
	for _, t := range top {
		h := t.Hour.Unix()
		name, err := site(t.Hour, t.Site)
		if err != nil {
			return fmt.Errorf("save rollup: %w", err)
		}
		value, err := capped(fmt.Sprintf("t/%d/%s/%s/%s", h, name, t.Dim, t.Outcome), t.Value, rollupListValues,
			`SELECT DISTINCT value FROM rollup_top WHERE hour = ? AND site = ? AND dim = ? AND outcome = ? AND value <> ?`, h, name, t.Dim, t.Outcome, RollupOther)
		if err != nil {
			return fmt.Errorf("save rollup: %w", err)
		}
		if _, err := tx.Exec(`INSERT INTO rollup_top (hour, site, dim, value, outcome, layer, n) VALUES (?,?,?,?,?,?,?)
			ON CONFLICT DO UPDATE SET n = n + excluded.n`, h, name, t.Dim, value, t.Outcome, t.Layer, t.N); err != nil {
			return fmt.Errorf("save rollup top: %w", err)
		}
	}
	groups := map[int64]int{}
	events := slices.Clone(b.Events)
	slices.SortStableFunc(events, func(x, y RollupEvent) int { return y.N - x.N })
	for _, e := range events {
		name, err := site(e.Bucket, e.Site)
		if err != nil {
			return fmt.Errorf("save rollup: %w", err)
		}
		res, err := tx.Exec(`UPDATE rollup_events SET n = n + ?, last = max(last, ?)
			WHERE bucket = ? AND site = ? AND ip = ? AND layer = ? AND path = ? AND outcome = ?`,
			e.N, unix(e.Last), e.Bucket.Unix(), name, e.IP, e.Layer, e.Path, e.Outcome)
		if err != nil {
			return fmt.Errorf("save rollup events: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n > 0 {
			continue
		}
		h := e.Bucket.Truncate(time.Hour).Unix()
		if _, ok := groups[h]; !ok {
			var n int
			if err := tx.QueryRow(`SELECT count(*) FROM rollup_events WHERE bucket >= ? AND bucket < ?`, h, h+3600).Scan(&n); err != nil {
				return fmt.Errorf("save rollup events: %w", err)
			}
			groups[h] = n
		}
		if groups[h] >= rollupEventGroups {
			continue
		}
		groups[h]++
		if _, err := tx.Exec(`INSERT INTO rollup_events (bucket, site, ip, layer, path, outcome, country, network, n, last)
			VALUES (?,?,?,?,?,?,?,?,?,?)`, e.Bucket.Unix(), name, e.IP, e.Layer, e.Path, e.Outcome, e.Country, e.Network, e.N, unix(e.Last)); err != nil {
			return fmt.Errorf("save rollup events: %w", err)
		}
	}
	if _, err := tx.Exec(`INSERT INTO rollup_state (id, file_id, read_offset, marks_since) VALUES (1,?,?,?)
		ON CONFLICT(id) DO UPDATE SET file_id = excluded.file_id, read_offset = excluded.read_offset, marks_since = excluded.marks_since`,
		st.FileID, st.Offset, unix(st.MarksSince)); err != nil {
		return fmt.Errorf("save rollup state: %w", err)
	}
	return tx.Commit()
}

// Total is the sum of the counts matching q, without loading the buckets.
func (s *Store) Total(q RollupQuery) (int, error) {
	cond, args := q.where("bucket", "site", "layer", "outcome")
	var n int
	if err := s.db.QueryRow(`SELECT coalesce(sum(n),0) FROM rollup_counts WHERE `+cond, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("rollup total: %w", err)
	}
	return n, nil
}

// Counts returns the 5-minute buckets matching q's time, site, layer and outcome.
func (s *Store) Counts(q RollupQuery) ([]RollupCount, error) {
	cond, args := q.where("bucket", "site", "layer", "outcome")
	rows, err := s.db.Query(`SELECT bucket, site, layer, outcome, n FROM rollup_counts WHERE `+cond+` ORDER BY bucket`, args...)
	if err != nil {
		return nil, fmt.Errorf("rollup counts: %w", err)
	}
	defer rows.Close()
	var out []RollupCount
	for rows.Next() {
		var c RollupCount
		var at int64
		if err := rows.Scan(&at, &c.Site, &c.Layer, &c.Outcome, &c.N); err != nil {
			return nil, fmt.Errorf("rollup counts: %w", err)
		}
		c.Bucket = time.Unix(at, 0)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Top returns the largest values of one list, over the hours in q.
func (s *Store) Top(dim string, q RollupQuery, limit int) ([]TopValue, error) {
	cond, args := q.where("hour", "site", "layer", "outcome")
	rows, err := s.db.Query(`SELECT value, sum(n) AS total FROM rollup_top WHERE dim = ? AND `+cond+
		` GROUP BY value ORDER BY total DESC, value LIMIT ?`, append(append([]any{dim}, args...), limit)...)
	if err != nil {
		return nil, fmt.Errorf("rollup top: %w", err)
	}
	defer rows.Close()
	var out []TopValue
	for rows.Next() {
		var v TopValue
		if err := rows.Scan(&v.Value, &v.N); err != nil {
			return nil, fmt.Errorf("rollup top: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Events returns the newest groups matching q; limit 0 means all of them.
func (s *Store) Events(q RollupQuery, limit int) ([]RollupEvent, error) {
	if limit <= 0 {
		limit = -1
	}
	cond, args := q.where("bucket", "site", "layer", "outcome", "ip", "path", "country", "network")
	rows, err := s.db.Query(`SELECT bucket, last, site, ip, layer, path, outcome, country, network, n FROM rollup_events WHERE `+
		cond+` ORDER BY last DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, fmt.Errorf("rollup events: %w", err)
	}
	defer rows.Close()
	var out []RollupEvent
	for rows.Next() {
		var e RollupEvent
		var bucket, last int64
		if err := rows.Scan(&bucket, &last, &e.Site, &e.IP, &e.Layer, &e.Path, &e.Outcome, &e.Country, &e.Network, &e.N); err != nil {
			return nil, fmt.Errorf("rollup events: %w", err)
		}
		e.Bucket, e.Last = time.Unix(bucket, 0), time.Unix(last, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneRollups deletes rollup rows older than olderThan.
func (s *Store) PruneRollups(olderThan time.Time) (int64, error) {
	var total int64
	for table, col := range map[string]string{"rollup_counts": "bucket", "rollup_top": "hour", "rollup_events": "bucket"} {
		res, err := s.db.Exec(`DELETE FROM `+table+` WHERE `+col+` < ?`, olderThan.Unix())
		if err != nil {
			return total, fmt.Errorf("prune %s: %w", table, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}
