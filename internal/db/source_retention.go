package db

import (
	"database/sql"
	"time"
)

const sourceRetention = 90 * 24 * time.Hour

// Legacy tables feed startup backfills. Expire only their subscription rows
// in the same transaction so a restart cannot resurrect deleted sources.
func (s *Store) pruneSubscriptionSources(now time.Time) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range []string{"user_ip_activity", "subscription_clients", "device_fetches"} {
		if err := pruneSourceTable(tx, table, now.Add(-sourceRetention)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// The Go driver understands both current DATETIME and old Go timestamps
// with timezone names and monotonic suffixes, which SQLite julianday cannot parse.
func pruneSourceTable(tx *sql.Tx, table string, cutoff time.Time) error {
	query := "SELECT rowid,last_seen_at FROM " + table + " WHERE last_seen_at < ?"
	if table == "user_ip_activity" {
		query += " AND protocol='sub-fetch'"
	}
	// Allow for timezone offsets when preselecting candidates by date.
	rows, err := tx.Query(query, cutoff.UTC().Add(48*time.Hour).Format("2006-01-02"))
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		var value any
		if err := rows.Scan(&id, &value); err != nil {
			return err
		}
		if seen, ok := value.(time.Time); ok && !seen.IsZero() && seen.Before(cutoff) {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	stmt, err := tx.Prepare("DELETE FROM " + table + " WHERE rowid=?")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, id := range ids {
		if _, err := stmt.Exec(id); err != nil {
			return err
		}
	}
	return nil
}
