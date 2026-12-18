package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
)

type User struct {
	Devices        []Device  `json:"devices"`
	DeviceID       int64     `json:"-"`
	Owner          string    `json:"-"`
	Routes         Routes    `json:"-"`
	ID             int64     `json:"id"`
	Username       string    `json:"username"`
	DisplayName    string    `json:"display_name"`
	XrayUUID       string    `json:"-"` // Never expose raw proxy credentials in list APIs
	Hy2Password    string    `json:"-"` // Never expose raw proxy credentials in list APIs
	SubToken       string    `json:"sub_token,omitempty"`
	Enabled        bool      `json:"enabled"`
	MonthlyQuotaGB float64   `json:"monthly_quota_gb"`
	Note           string    `json:"note"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`

	TodayDownBytes int64 `json:"today_down_bytes"`
	TodayUpBytes   int64 `json:"today_up_bytes"`
	MonthDownBytes int64 `json:"month_down_bytes"`
	MonthUpBytes   int64 `json:"month_up_bytes"`
	Online         bool  `json:"online"`
}

type TrafficPoint struct {
	Date          string `json:"date,omitempty"`
	Label         string `json:"label"`
	DownlinkBytes int64  `json:"downlink_bytes"`
	UplinkBytes   int64  `json:"uplink_bytes"`
}

type InboundTraffic struct {
	InboundTag    string `json:"inbound_tag"`
	DownlinkBytes int64  `json:"downlink_bytes"`
	UplinkBytes   int64  `json:"uplink_bytes"`
}

type IPActivity struct {
	Self         bool       `json:"self,omitempty"`
	DeviceID     int64      `json:"device_id,omitempty"`
	DeviceLabel  string     `json:"device_label,omitempty"`
	FirstSeenAt  *time.Time `json:"first_seen_at,omitempty"`
	FetchCount   int64      `json:"fetch_count,omitempty"`
	ISP          string     `json:"isp,omitempty"`
	UserID       int64      `json:"user_id"`
	Username     string     `json:"username"`
	ClientIP     string     `json:"client_ip"`
	GeoLabel     string     `json:"geo_label"`
	Protocol     string     `json:"protocol"`
	ClientUA     string     `json:"client_ua"`
	LastSeenAt   time.Time  `json:"last_seen_at"`
	ConnCount24h int        `json:"conn_count_24h"`
	Online       bool       `json:"online"`
}

type AuditEvent struct {
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Detail    string    `json:"detail"`
	ID        int64     `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	ClientIP  string    `json:"client_ip"`
	Username  string    `json:"username"`
	Success   bool      `json:"success"`
	Reason    string    `json:"reason"`
	UserAgent string    `json:"user_agent"`
}

type IPBan struct {
	ClientIP    string     `json:"client_ip"`
	FailCount   int        `json:"fail_count"`
	BannedUntil *time.Time `json:"banned_until"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

type Admin struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func RandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) HasAnyAdmin() (bool, error) {
	var cnt int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM admins`).Scan(&cnt); err != nil {
		return false, err
	}
	return cnt > 0, nil
}

func (s *Store) GetAdminByUsername(username string) (*Admin, error) {
	var a Admin
	err := s.DB.QueryRow(`SELECT id, username, password_hash, created_at, updated_at FROM admins WHERE username = ?`, username).
		Scan(&a.ID, &a.Username, &a.PasswordHash, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) CreateInitialAdmin(username, passwordHash string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var cnt int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM admins`).Scan(&cnt); err != nil {
		return err
	}
	if cnt > 0 {
		return errors.New("admin already initialized")
	}
	if _, err := tx.Exec(`INSERT INTO admins (username, password_hash) VALUES (?, ?)`, username, passwordHash); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListUsers(today, monthPrefix string) ([]User, error) {
	rows, err := s.userConn().Query(`
		SELECT id, username, display_name, xray_uuid, hy2_password, sub_token,
		       enabled, monthly_quota_gb, note, created_at, updated_at, routes
		FROM users ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []User
	idx := map[int64]int{}
	for rows.Next() {
		var u User
		u.Routes.profile = s.RouteConfig
		var en int
		if err := rows.Scan(
			&u.ID, &u.Username, &u.DisplayName, &u.XrayUUID, &u.Hy2Password, &u.SubToken,
			&en, &u.MonthlyQuotaGB, &u.Note, &u.CreatedAt, &u.UpdatedAt, &u.Routes,
		); err != nil {
			return nil, err
		}
		u.Enabled = en == 1
		idx[u.ID] = len(users)
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if today != "" {
		r2, err := s.userConn().Query(`
			SELECT user_id, COALESCE(SUM(downlink_bytes),0), COALESCE(SUM(uplink_bytes),0)
			FROM traffic_daily WHERE day = ? AND user_id > 0 GROUP BY user_id
		`, today)
		if err == nil {
			defer r2.Close()
			for r2.Next() {
				var uid, dl, ul int64
				if r2.Scan(&uid, &dl, &ul) == nil {
					if i, ok := idx[uid]; ok {
						users[i].TodayDownBytes = dl
						users[i].TodayUpBytes = ul
					}
				}
			}
		}
	}

	if monthPrefix != "" {
		r3, err := s.userConn().Query(`
			SELECT user_id, COALESCE(SUM(downlink_bytes),0), COALESCE(SUM(uplink_bytes),0)
			FROM traffic_daily WHERE day LIKE ? AND user_id > 0 GROUP BY user_id
		`, monthPrefix+"%")
		if err == nil {
			defer r3.Close()
			for r3.Next() {
				var uid, dl, ul int64
				if r3.Scan(&uid, &dl, &ul) == nil {
					if i, ok := idx[uid]; ok {
						users[i].MonthDownBytes = dl
						users[i].MonthUpBytes = ul
					}
				}
			}
		}
	}

	return users, s.attachDevices(users, idx)
}

func (s *Store) CreateUser(username, displayName, note string, monthlyQuotaGB float64) (*User, error) {
	if displayName == "" {
		displayName = username
	}
	u := &User{
		Routes:         Routes{profile: s.RouteConfig},
		Username:       username,
		DisplayName:    displayName,
		XrayUUID:       uuid.NewString(),
		Hy2Password:    RandomHex(16),
		SubToken:       RandomHex(16),
		Enabled:        true,
		MonthlyQuotaGB: monthlyQuotaGB,
		Note:           note,
	}
	res, err := s.userConn().Exec(`
		INSERT INTO users (username, display_name, xray_uuid, hy2_password, sub_token, enabled, monthly_quota_gb, note)
		VALUES (?, ?, ?, ?, ?, 1, ?, ?)
	`, u.Username, u.DisplayName, u.XrayUUID, u.Hy2Password, u.SubToken, u.MonthlyQuotaGB, u.Note)
	if err != nil {
		return nil, err
	}
	u.ID, _ = res.LastInsertId()
	u.CreatedAt = time.Now()
	u.UpdatedAt = u.CreatedAt
	return u, nil
}

func (s *Store) UpdateUser(id int64, displayName, note *string, enabled *bool, quotaGB *float64) error {
	if displayName != nil {
		if _, err := s.userConn().Exec(`UPDATE users SET display_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, *displayName, id); err != nil {
			return err
		}
	}
	if note != nil {
		if _, err := s.userConn().Exec(`UPDATE users SET note = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, *note, id); err != nil {
			return err
		}
	}
	if enabled != nil {
		en := 0
		if *enabled {
			en = 1
		}
		if _, err := s.userConn().Exec(`UPDATE users SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, en, id); err != nil {
			return err
		}
	}
	if quotaGB != nil {
		if _, err := s.userConn().Exec(`UPDATE users SET monthly_quota_gb = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, *quotaGB, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ResetSubToken(id int64) (string, error) {
	tok := RandomHex(16)
	res, err := s.userConn().Exec(`UPDATE users SET sub_token = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND EXISTS (SELECT 1 FROM devices WHERE user_id=users.id AND is_primary=1)`, tok, id)
	if err != nil {
		return "", err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return "", sql.ErrNoRows
	}
	return tok, nil
}

func (s *Store) DeleteUser(id int64) error {
	_, err := s.userConn().Exec(`DELETE FROM users WHERE id = ?`, id)
	return err
}

// RecordCumulativeTraffic computes delta from persistent checkpoint (handling service restarts where counter drops)
// and atomically updates traffic_samples, traffic_daily, and traffic_checkpoints in one transaction.
func (s *Store) RecordCumulativeTraffic(sampledAt time.Time, userID int64, source, entityKey, inboundTag string, totalUp, totalDown int64) error {
	return s.RecordDeviceTraffic(sampledAt, userID, 0, source, entityKey, inboundTag, totalUp, totalDown)
}

func (s *Store) RecordDeviceTraffic(sampledAt time.Time, userID, deviceID int64, source, entityKey, inboundTag string, totalUp, totalDown int64) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var prevUp, prevDown int64
	err = tx.QueryRow(`SELECT last_uplink, last_downlink FROM traffic_checkpoints WHERE source = ? AND entity_key = ?`, source, entityKey).
		Scan(&prevUp, &prevDown)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	deltaUp := totalUp - prevUp
	if totalUp < prevUp {
		// Service restarted and counter reset to 0
		deltaUp = totalUp
	}
	deltaDown := totalDown - prevDown
	if totalDown < prevDown {
		deltaDown = totalDown
	}

	if _, err := tx.Exec(`
		INSERT INTO traffic_checkpoints (source, entity_key, last_uplink, last_downlink, updated_at)
		VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(source, entity_key) DO UPDATE SET
			last_uplink = excluded.last_uplink,
			last_downlink = excluded.last_downlink,
			updated_at = CURRENT_TIMESTAMP
	`, source, entityKey, totalUp, totalDown); err != nil {
		return err
	}

	if deltaUp > 0 || deltaDown > 0 {
		day := sampledAt.Format("2006-01-02")
		if deviceID > 0 {
			if _, err := tx.Exec(`INSERT INTO device_daily(device_id,day,source,up,down) VALUES(?,?,?,?,?)
  ON CONFLICT(device_id,day,source) DO UPDATE SET up=up+excluded.up,down=down+excluded.down`, deviceID, day, source, deltaUp, deltaDown); err != nil {
				return err
			}
		}
		var uidArg any
		if userID > 0 {
			uidArg = userID
		}
		if _, err := tx.Exec(`
			INSERT INTO traffic_samples (sampled_at, user_id, source, inbound_tag, uplink_bytes, downlink_bytes,device_id)
			VALUES (?, ?, ?, ?, ?, ?,?)
		`, sampledAt, uidArg, source, inboundTag, deltaUp, deltaDown, deviceID); err != nil {
			return err
		}
		if _, err := tx.Exec(`
			INSERT INTO traffic_daily (day, user_id, inbound_tag, uplink_bytes, downlink_bytes)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(day, user_id, inbound_tag) DO UPDATE SET
				uplink_bytes = uplink_bytes + excluded.uplink_bytes,
				downlink_bytes = downlink_bytes + excluded.downlink_bytes
		`, day, userID, inboundTag, deltaUp, deltaDown); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecordTraffic writes an explicit delta directly (used for dev seeding and tests).
func (s *Store) RecordTraffic(sampledAt time.Time, userID int64, source, inboundTag string, uplink, downlink int64) error {
	if uplink <= 0 && downlink <= 0 {
		return nil
	}
	day := sampledAt.Format("2006-01-02")
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var uidArg any
	if userID > 0 {
		uidArg = userID
	}
	if _, err := tx.Exec(`
		INSERT INTO traffic_samples (sampled_at, user_id, source, inbound_tag, uplink_bytes, downlink_bytes)
		VALUES (?, ?, ?, ?, ?, ?)
	`, sampledAt, uidArg, source, inboundTag, uplink, downlink); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO traffic_daily (day, user_id, inbound_tag, uplink_bytes, downlink_bytes)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(day, user_id, inbound_tag) DO UPDATE SET
			uplink_bytes = uplink_bytes + excluded.uplink_bytes,
			downlink_bytes = downlink_bytes + excluded.downlink_bytes
	`, day, userID, inboundTag, uplink, downlink); err != nil {
		return err
	}
	return tx.Commit()
}

// QueryDailyTraffic queries ONLY user rows (user_id > 0) when userID == 0, avoiding double-counting inbound rows (user_id = 0).
func (s *Store) QueryDailyTraffic(days int, userID int64) ([]TrafficPoint, error) {
	if days <= 0 {
		days = 7
	}
	return s.dailyTraffic(time.Now(), days, userID, 0)
}

func (s *Store) dailyTraffic(now time.Time, days int, userID, deviceID int64) ([]TrafficPoint, error) {
	start := now.AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	query := `
		SELECT day, COALESCE(SUM(downlink_bytes),0), COALESCE(SUM(uplink_bytes),0)
		FROM traffic_daily
		WHERE day BETWEEN ? AND ? AND ((? = 0 AND user_id > 0) OR (? > 0 AND user_id = ?))
		GROUP BY day ORDER BY day ASC
	`
	args := []any{start, now.Format(time.DateOnly), userID, userID, userID}
	if deviceID > 0 {
		query = `SELECT day,SUM(down),SUM(up) FROM device_daily
  WHERE day BETWEEN ? AND ? AND device_id=? GROUP BY day ORDER BY day`
		args = []any{start, now.Format(time.DateOnly), deviceID}
	}
	rows, err := s.DB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byDay := map[string]TrafficPoint{}
	for rows.Next() {
		var p TrafficPoint
		if err := rows.Scan(&p.Label, &p.DownlinkBytes, &p.UplinkBytes); err != nil {
			return nil, err
		}
		byDay[p.Label] = p
	}

	out := make([]TrafficPoint, 0, days)
	for i := days - 1; i >= 0; i-- {
		d := now.AddDate(0, 0, -i)
		key := d.Format("2006-01-02")
		p := byDay[key]
		p.Label = d.Format("01/02")
		out = append(out, p)
	}
	return out, nil
}

func (s *Store) QueryWeeklyTraffic(weeks int, userID int64) ([]TrafficPoint, error) {
	if weeks <= 0 {
		weeks = 4
	}
	return s.weeklyTraffic(time.Now(), weeks, userID)
}

func (s *Store) weeklyTraffic(now time.Time, weeks int, userID int64) ([]TrafficPoint, error) {
	// Bucket by Monday, even if a week spans two calendar years.
	days := (weeks-1)*7 + (int(now.Weekday())+6)%7 + 1
	daily, err := s.dailyTraffic(now, days, userID, 0)
	if err != nil {
		return nil, err
	}
	out := make([]TrafficPoint, weeks)
	for i, p := range daily {
		w := &out[i/7]
		if i%7 == 0 {
			w.Label = p.Label + "–" + daily[min(i+6, days-1)].Label
		}
		w.UplinkBytes += p.UplinkBytes
		w.DownlinkBytes += p.DownlinkBytes
	}
	return out, nil
}

func (s *Store) QueryInboundBreakdown(days int) ([]InboundTraffic, error) {
	start := time.Now().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	// Prefer dedicated inbound rows (user_id = 0); fall back to user rows if only user rows exist (e.g. dev mode)
	rows, err := s.DB.Query(`
		SELECT inbound_tag, COALESCE(SUM(downlink_bytes),0), COALESCE(SUM(uplink_bytes),0)
		FROM traffic_daily
		WHERE day >= ? AND (user_id = 0 OR inbound_tag = 'hysteria2')
		GROUP BY inbound_tag ORDER BY SUM(downlink_bytes + uplink_bytes) DESC
	`, start)
	if err != nil {
		return nil, err
	}
	var out []InboundTraffic
	for rows.Next() {
		var it InboundTraffic
		if err := rows.Scan(&it.InboundTag, &it.DownlinkBytes, &it.UplinkBytes); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, it)
	}
	rows.Close()

	if len(out) == 0 {
		rows2, err := s.DB.Query(`
			SELECT inbound_tag, COALESCE(SUM(downlink_bytes),0), COALESCE(SUM(uplink_bytes),0)
			FROM traffic_daily
			WHERE day >= ? AND user_id > 0
			GROUP BY inbound_tag ORDER BY SUM(downlink_bytes + uplink_bytes) DESC
		`, start)
		if err != nil {
			return nil, err
		}
		defer rows2.Close()
		for rows2.Next() {
			var it InboundTraffic
			if err := rows2.Scan(&it.InboundTag, &it.DownlinkBytes, &it.UplinkBytes); err != nil {
				return nil, err
			}
			out = append(out, it)
		}
	}
	return out, nil
}

func (s *Store) UpsertIPActivity(userID int64, clientIP, geo, proto, ua string, seenAt time.Time) error {
	if proto == "sub-fetch" {
		var id int64
		if err := s.DB.QueryRow("SELECT id FROM devices WHERE user_id=? AND is_primary=1", userID).Scan(&id); err != nil {
			return err
		}
		return s.RecordFetch(userID, id, clientIP, ua, seenAt)
	}
	_, err := s.DB.Exec(`
        INSERT INTO user_ip_activity (user_id, client_ip, geo_label, protocol, client_ua, last_seen_at, conn_count_24h)
		VALUES (?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT(user_id, client_ip, protocol) DO UPDATE SET
			geo_label = CASE WHEN excluded.geo_label != '' THEN excluded.geo_label ELSE geo_label END,
			client_ua = CASE WHEN excluded.client_ua != '' THEN excluded.client_ua ELSE client_ua END,
			last_seen_at = excluded.last_seen_at,
			conn_count_24h = CASE WHEN last_seen_at < datetime('now', '-1 day') THEN 1 ELSE conn_count_24h + 1 END
	`, userID, clientIP, geo, proto, ua, seenAt)
	return err
}

func (s *Store) ListIPActivities(limit int) ([]IPActivity, error) {
	if limit <= 0 {
		limit = 50
	}
	return s.listIPActivities(limit, false)
}

// Subscription sources must be filtered by device before any display limit.
func (s *Store) ListSubscriptionSources() ([]IPActivity, error) {
	return s.listIPActivities(-1, true)
}

func (s *Store) listIPActivities(limit int, subscriptionsOnly bool) ([]IPActivity, error) {
	rows, err := s.DB.Query(`
		SELECT a.user_id, COALESCE(u.username, 'deleted'), a.client_ip, a.geo_label, a.protocol, a.client_ua, a.last_seen_at, a.conn_count_24h, a.first_seen_at, a.fetch_count,a.device_id,coalesce(d.label,'')
		FROM (
            SELECT user_id,client_ip,geo_label,protocol,client_ua,last_seen_at,conn_count_24h,NULL AS first_seen_at,0 AS fetch_count,0 AS device_id
            FROM user_ip_activity WHERE NOT ? AND protocol <> 'sub-fetch'
            UNION ALL
            SELECT user_id,client_ip,'','sub-fetch',client_ua,last_seen_at,0,first_seen_at,fetch_count,device_id FROM device_fetches
        ) a
        LEFT JOIN usage_users u ON u.id = a.user_id LEFT JOIN usage_devices d ON d.id=a.device_id AND d.user_id=a.user_id
        ORDER BY a.last_seen_at DESC,a.device_id,a.client_ip,a.client_ua LIMIT ?
	`, subscriptionsOnly, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now()
	cutoff := now.Add(-10 * time.Minute)
	sourceCutoff := now.Add(-sourceRetention)
	var out []IPActivity
	for rows.Next() {
		var a IPActivity
		if err := rows.Scan(&a.UserID, &a.Username, &a.ClientIP, &a.GeoLabel, &a.Protocol, &a.ClientUA, &a.LastSeenAt, &a.ConnCount24h, &a.FirstSeenAt, &a.FetchCount, &a.DeviceID, &a.DeviceLabel); err != nil {
			return nil, err
		}
		if subscriptionsOnly && a.LastSeenAt.Before(sourceCutoff) {
			continue
		}
		// Subscription fetches are NOT live VPN sessions
		a.Online = a.Protocol != "sub-fetch" && a.LastSeenAt.After(cutoff)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SubscriptionIPCount() (int, error) {
	list, err := s.ListSubscriptionSources()
	return DistinctSourceIPs(list), err
}

func DistinctSourceIPs(list []IPActivity) int {
	ips := make(map[string]struct{})
	for _, a := range list {
		ips[a.ClientIP] = struct{}{}
	}
	return len(ips)
}

func (s *Store) GetIPBan(ip string) (*IPBan, error) {
	var b IPBan
	var until sql.NullTime
	err := s.DB.QueryRow(`SELECT client_ip, fail_count, banned_until, updated_at FROM ip_bans WHERE client_ip = ?`, ip).
		Scan(&b.ClientIP, &b.FailCount, &until, &b.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if until.Valid {
		t := until.Time
		b.BannedUntil = &t
	}
	return &b, nil
}

// RecordIPFailureAtomic atomically increments fail_count and sets progressive lockout in one transaction.
func (s *Store) RecordIPFailureAtomic(ip string, maxFailures int, baseLockout time.Duration) (int, *time.Time, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`
		INSERT INTO ip_bans (client_ip, fail_count, updated_at)
		VALUES (?, 1, CURRENT_TIMESTAMP)
		ON CONFLICT(client_ip) DO UPDATE SET
			fail_count = fail_count + 1,
			updated_at = CURRENT_TIMESTAMP
	`, ip); err != nil {
		return 0, nil, err
	}

	var failCount int
	if err := tx.QueryRow(`SELECT fail_count FROM ip_bans WHERE client_ip = ?`, ip).Scan(&failCount); err != nil {
		return 0, nil, err
	}

	var bannedUntil *time.Time
	now := time.Now()
	if failCount >= maxFailures*3 {
		t := now.Add(24 * time.Hour)
		bannedUntil = &t
	} else if failCount >= maxFailures*2 {
		t := now.Add(baseLockout * 4)
		bannedUntil = &t
	} else if failCount >= maxFailures {
		t := now.Add(baseLockout)
		bannedUntil = &t
	}

	if bannedUntil != nil {
		if _, err := tx.Exec(`UPDATE ip_bans SET banned_until = ?, updated_at = CURRENT_TIMESTAMP WHERE client_ip = ?`, *bannedUntil, ip); err != nil {
			return failCount, nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return failCount, nil, err
	}
	return failCount, bannedUntil, nil
}

func (s *Store) ClearIPBan(ip string) error {
	_, err := s.DB.Exec(`DELETE FROM ip_bans WHERE client_ip = ?`, ip)
	return err
}

func (s *Store) ListActiveBans() ([]IPBan, error) {
	rows, err := s.DB.Query(`
		SELECT client_ip, fail_count, banned_until, updated_at
		FROM ip_bans WHERE banned_until > CURRENT_TIMESTAMP
		ORDER BY banned_until DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []IPBan
	for rows.Next() {
		var b IPBan
		var until sql.NullTime
		if err := rows.Scan(&b.ClientIP, &b.FailCount, &until, &b.UpdatedAt); err != nil {
			return nil, err
		}
		if until.Valid {
			t := until.Time
			b.BannedUntil = &t
		}
		out = append(out, b)
	}
	return out, nil
}

// PruneOldRecords keeps SQLite small on 1C1G disks.
func (s *Store) PruneOldRecords() error {
	_, _ = s.DB.Exec("DELETE FROM device_sessions WHERE active=0 AND seen<unixepoch('now','-30 days')")
	_, _ = s.DB.Exec(`DELETE FROM traffic_samples WHERE sampled_at < datetime('now', '-30 days')`)
	_, _ = s.DB.Exec(`DELETE FROM login_audits WHERE created_at < datetime('now', '-90 days')`)
	_, _ = s.DB.Exec(`DELETE FROM ip_bans WHERE banned_until IS NOT NULL AND banned_until < datetime('now', '-7 days')`)
	return s.pruneSubscriptionSources(time.Now())
}

func (s *Store) RecordFetch(userID, deviceID int64, clientIP, ua string, seenAt time.Time) error {
	if len(ua) > 512 {
		ua = ua[:512]
	}
	stamp := seenAt.Local().Format("2006-01-02 15:04:05.000000000-07:00")
	_, err := s.DB.Exec(`INSERT INTO device_fetches(user_id,device_id,client_ip,client_ua,last_seen_at,first_seen_at)
			VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,device_id,client_ip,client_ua) DO UPDATE SET
			first_seen_at=min(first_seen_at,excluded.first_seen_at),
			last_seen_at=max(last_seen_at,excluded.last_seen_at), fetch_count=fetch_count+1`,
		userID, deviceID, clientIP, ua, stamp, stamp)
	return err
}
