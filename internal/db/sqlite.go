package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
	"vpn-panel/internal/config"
)

type Store struct {
	RouteConfig config.RoutePair
	DB          *sql.DB
	tx          *sql.Tx
}

func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("mkdir db dir: %w", err)
		}
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", path)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	s := &Store{DB: sqlDB, RouteConfig: config.DefaultRoutes()}
	if err := s.migrate(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.DB.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS admins (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    username         TEXT NOT NULL UNIQUE,
    display_name     TEXT NOT NULL,
    xray_uuid        TEXT NOT NULL UNIQUE,
    hy2_password     TEXT NOT NULL,
    sub_token        TEXT NOT NULL UNIQUE,
    enabled          INTEGER NOT NULL DEFAULT 1,
    monthly_quota_gb REAL NOT NULL DEFAULT 0,
    note             TEXT NOT NULL DEFAULT '',
    created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS traffic_samples (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    sampled_at     DATETIME NOT NULL,
    user_id        INTEGER,
    source         TEXT NOT NULL,
    inbound_tag    TEXT NOT NULL,
    uplink_bytes   INTEGER NOT NULL DEFAULT 0,
    downlink_bytes INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_samples_time_user ON traffic_samples(sampled_at, user_id);

CREATE TABLE IF NOT EXISTS traffic_daily (
    day            TEXT NOT NULL,
    user_id        INTEGER NOT NULL,
    inbound_tag    TEXT NOT NULL,
    uplink_bytes   INTEGER NOT NULL DEFAULT 0,
    downlink_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, user_id, inbound_tag)
);

CREATE TABLE IF NOT EXISTS traffic_checkpoints (
    source           TEXT NOT NULL,
    entity_key       TEXT NOT NULL,
    last_uplink      INTEGER NOT NULL DEFAULT 0,
    last_downlink    INTEGER NOT NULL DEFAULT 0,
    updated_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (source, entity_key)
);

CREATE TABLE IF NOT EXISTS user_ip_activity (
    user_id        INTEGER NOT NULL,
    client_ip      TEXT NOT NULL,
    geo_label      TEXT NOT NULL DEFAULT '',
    protocol       TEXT NOT NULL,
    client_ua      TEXT NOT NULL DEFAULT '',
    last_seen_at   DATETIME NOT NULL,
    conn_count_24h INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (user_id, client_ip, protocol)
);

CREATE TABLE IF NOT EXISTS subscription_clients (
    user_id      INTEGER NOT NULL,
    client_ip    TEXT NOT NULL,
    client_ua    TEXT NOT NULL,
    last_seen_at DATETIME NOT NULL,
    first_seen_at DATETIME,
    fetch_count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (user_id, client_ip, client_ua)
);
CREATE INDEX IF NOT EXISTS idx_sub_clients_last ON subscription_clients(last_seen_at DESC);

-- Backfill earlier fetches without replacing more recent observations.
INSERT OR IGNORE INTO subscription_clients (user_id, client_ip, client_ua, last_seen_at)
SELECT user_id, client_ip, client_ua, last_seen_at FROM user_ip_activity WHERE protocol = 'sub-fetch';

CREATE TABLE IF NOT EXISTS login_audits (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    client_ip   TEXT NOT NULL,
    username    TEXT NOT NULL,
    success     INTEGER NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_login_audits_time ON login_audits(created_at DESC);

CREATE TABLE IF NOT EXISTS ip_bans (
    client_ip    TEXT PRIMARY KEY,
    fail_count   INTEGER NOT NULL DEFAULT 0,
    banned_until DATETIME,
    updated_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := s.DB.Exec(schema); err != nil {
		return err
	}
	// Existing rows only prove one fetch. NULL marks an unknown first fetch.
	for _, column := range []struct{ name, definition string }{
		{"first_seen_at", "DATETIME"},
		{"fetch_count", "INTEGER NOT NULL DEFAULT 1"},
	} {
		var exists bool
		if err := s.DB.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('subscription_clients') WHERE name=?)", column.name).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := s.DB.Exec("ALTER TABLE subscription_clients ADD COLUMN " + column.name + " " + column.definition); err != nil {
				return err
			}
		}
	}
	if _, err := s.DB.Exec(deviceSchema + fetchSchema + monitorSchema); err != nil {
		return err
	}
	if err := s.migrateAudits(); err != nil {
		return err
	}
	if err := s.migrateDeviceSamples(); err != nil {
		return err
	}
	var count int
	if err := s.DB.QueryRow("SELECT count(*) FROM pragma_table_info('users') WHERE name='routes'").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		_, err := s.DB.Exec("ALTER TABLE users ADD COLUMN routes TEXT NOT NULL DEFAULT '{}'")
		return err
	}
	return nil
}

// Pre-upgrade device totals have no sample timestamp. Save them once so a
// full day can be reconciled without inventing hourly attribution.
func (s *Store) migrateDeviceSamples() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('traffic_samples') WHERE name='device_id')").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err = tx.Exec(`
 ALTER TABLE traffic_samples ADD COLUMN device_id INTEGER NOT NULL DEFAULT 0;
 CREATE INDEX idx_device_samples ON traffic_samples(device_id,sampled_at) WHERE device_id>0;
 CREATE TABLE device_unallocated (
 device_id INTEGER NOT NULL,day TEXT NOT NULL,up INTEGER NOT NULL,down INTEGER NOT NULL,
 PRIMARY KEY(device_id,day)
 );
 INSERT INTO device_unallocated SELECT device_id,day,sum(up),sum(down) FROM device_daily GROUP BY device_id,day;
`); err != nil {
			return err
		}
	}
	// Preserve ownership before ON DELETE SET NULL clears the live foreign key.
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('traffic_samples') WHERE name='archived_user_id')").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err = tx.Exec("ALTER TABLE traffic_samples ADD COLUMN archived_user_id INTEGER"); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`
CREATE TRIGGER IF NOT EXISTS archive_user BEFORE DELETE ON users BEGIN
 INSERT INTO deleted_users VALUES(OLD.id, OLD.username);
 UPDATE traffic_samples SET archived_user_id=OLD.id WHERE user_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS archive_device AFTER DELETE ON devices BEGIN
 INSERT INTO deleted_devices VALUES(OLD.id, OLD.user_id, OLD.label, OLD.is_primary);
 UPDATE device_sessions SET active=0 WHERE device_id=OLD.id AND active=1;
 UPDATE users SET sub_token=lower(hex(randomblob(24))),xray_uuid=lower(hex(randomblob(16))),
   hy2_password='',routes='{}',updated_at=CURRENT_TIMESTAMP
 WHERE OLD.is_primary=1 AND id=OLD.user_id;
END;`); err != nil {
		return err
	}
	return tx.Commit()
}
