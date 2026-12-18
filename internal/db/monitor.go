package db

import "time"

const monitorSchema = `
CREATE TABLE IF NOT EXISTS device_daily (
 device_id INTEGER NOT NULL, day TEXT NOT NULL, source TEXT NOT NULL,
 up INTEGER NOT NULL, down INTEGER NOT NULL, PRIMARY KEY(device_id,day,source)
);
CREATE TABLE IF NOT EXISTS device_sessions (
 id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, source TEXT NOT NULL, ip TEXT NOT NULL,
 started INTEGER NOT NULL, seen INTEGER NOT NULL, peers INTEGER NOT NULL, active INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS open_device_session ON device_sessions(device_id,source,ip) WHERE active=1;
CREATE INDEX IF NOT EXISTS recent_device_sessions ON device_sessions(seen DESC);
CREATE TABLE IF NOT EXISTS device_lifetime (
 device_id INTEGER PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL
);
`

type Observation struct {
	DeviceID int64  `json:"device_id"`
	Source   string `json:"source"`
	IP       string `json:"ip"`
	Peers    int    `json:"peers"`
	Started  int64  `json:"started"`
	Seen     int64  `json:"seen"`
	Active   bool   `json:"active"`
	Geo      string `json:"geo,omitempty"`
	ISP      string `json:"isp,omitempty"`
	Self     bool   `json:"self,omitempty"`
}

type DeviceTotals struct {
	UserID  int64    `json:"user_id"`
	ID      int64    `json:"id"`
	User    string   `json:"user"`
	Label   string   `json:"label"`
	Enabled bool     `json:"enabled"`
	Deleted bool     `json:"deleted,omitempty"`
	First   int64    `json:"first"`
	Last    int64    `json:"last"`
	Today   [2]int64 `json:"today"`
	Month   [2]int64 `json:"month"`
	Total   [2]int64 `json:"total"`
}

// Consecutive samples approximate session duration. Never bridge a long collection gap.
func (s *Store) Observe(now time.Time, interval time.Duration, items []Observation) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stamp := now.Unix()
	if _, err = tx.Exec("UPDATE device_sessions SET active=0 WHERE active=1 AND seen<?", now.Add(-2*interval).Unix()); err != nil {
		return err
	}
	for _, item := range items {
		// A sampler started before deletion can finish after the archive transaction.
		var retired bool
		if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM deleted_devices WHERE id=?)", item.DeviceID).Scan(&retired); err != nil {
			return err
		}
		if retired {
			continue
		}
		if _, err = tx.Exec(`INSERT INTO device_sessions(device_id,source,ip,started,seen,peers,active)
   VALUES(?,?,?,?,?,?,1) ON CONFLICT(device_id,source,ip) WHERE active=1
   DO UPDATE SET seen=excluded.seen,peers=excluded.peers`, item.DeviceID, item.Source, item.IP, stamp, stamp, item.Peers); err != nil {
			return err
		}
		if _, err = tx.Exec(`INSERT INTO device_lifetime VALUES(?,?,?) ON CONFLICT(device_id)
  DO UPDATE SET last_seen=excluded.last_seen`, item.DeviceID, stamp, stamp); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("UPDATE device_sessions SET active=0 WHERE active=1 AND seen<?", stamp); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Observations() ([]Observation, error) {
	rows, err := s.DB.Query(`SELECT device_id,source,ip,started,seen,peers,active FROM device_sessions
 WHERE active=1 OR id IN (SELECT id FROM device_sessions WHERE active=0 ORDER BY seen DESC LIMIT 300)
 ORDER BY active DESC,seen DESC,id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Observation
	for rows.Next() {
		var o Observation
		if err = rows.Scan(&o.DeviceID, &o.Source, &o.IP, &o.Started, &o.Seen, &o.Peers, &o.Active); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) DeviceTotals(now time.Time) ([]DeviceTotals, error) {
	rows, err := s.DB.Query(`SELECT u.id,d.id,u.username,d.label,d.enabled AND u.enabled,d.deleted,
 coalesce(l.first_seen,0),coalesce(l.last_seen,0),
 coalesce(sum(t.up) FILTER(WHERE t.day=?1),0),coalesce(sum(t.down) FILTER(WHERE t.day=?1),0),
 coalesce(sum(t.up) FILTER(WHERE substr(t.day,1,7)=?2),0),coalesce(sum(t.down) FILTER(WHERE substr(t.day,1,7)=?2),0),
 coalesce(sum(t.up),0),coalesce(sum(t.down),0)
 FROM usage_devices d JOIN usage_users u ON u.id=d.user_id
 LEFT JOIN device_lifetime l ON l.device_id=d.id LEFT JOIN device_daily t ON t.device_id=d.id
 GROUP BY d.id ORDER BY u.id,d.id`, now.Format("2006-01-02"), now.Format("2006-01"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceTotals
	for rows.Next() {
		var d DeviceTotals
		if err = rows.Scan(&d.UserID, &d.ID, &d.User, &d.Label, &d.Enabled, &d.Deleted, &d.First, &d.Last, &d.Today[0], &d.Today[1], &d.Month[0], &d.Month[1], &d.Total[0], &d.Total[1]); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// User totals include account traffic from before per-device tracking.
func (s *Store) UserTotals(now time.Time) ([]DeviceTotals, error) {
	rows, err := s.DB.Query(`SELECT u.id,u.username,u.enabled,u.deleted,
 coalesce(sum(t.uplink_bytes) FILTER(WHERE t.day=?1),0),coalesce(sum(t.downlink_bytes) FILTER(WHERE t.day=?1),0),
 coalesce(sum(t.uplink_bytes) FILTER(WHERE substr(t.day,1,7)=?2),0),coalesce(sum(t.downlink_bytes) FILTER(WHERE substr(t.day,1,7)=?2),0),
 coalesce(sum(t.uplink_bytes),0),coalesce(sum(t.downlink_bytes),0)
 FROM usage_users u LEFT JOIN traffic_daily t ON t.user_id=u.id GROUP BY u.id ORDER BY u.id`, now.Format(time.DateOnly), now.Format("2006-01"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceTotals
	for rows.Next() {
		var d DeviceTotals
		if err = rows.Scan(&d.UserID, &d.User, &d.Enabled, &d.Deleted, &d.Today[0], &d.Today[1], &d.Month[0], &d.Month[1], &d.Total[0], &d.Total[1]); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
