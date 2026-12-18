package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// The primary device uses the original account credentials, including per-route overrides.
const deviceSchema = `
CREATE TABLE IF NOT EXISTS devices (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 label TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 1,
 is_primary INTEGER NOT NULL DEFAULT 0,
 token TEXT UNIQUE, uuid TEXT UNIQUE, password TEXT,
 UNIQUE(user_id,label),
 CHECK ((is_primary=1 AND token IS NULL AND uuid IS NULL AND password IS NULL)
     OR (is_primary=0 AND token IS NOT NULL AND uuid IS NOT NULL AND password IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS one_primary ON devices(user_id) WHERE is_primary=1;
CREATE TRIGGER IF NOT EXISTS primary_device AFTER INSERT ON users
BEGIN
 INSERT INTO devices(user_id,label,is_primary) VALUES(NEW.id,'默认设备',1);
END;
CREATE TABLE IF NOT EXISTS deleted_devices (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, label TEXT NOT NULL, is_primary INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS deleted_by_user ON deleted_devices(user_id,is_primary);
CREATE TABLE IF NOT EXISTS deleted_users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
CREATE VIEW IF NOT EXISTS usage_devices AS
 SELECT id,user_id,label,is_primary,enabled,0 AS deleted FROM devices
 UNION ALL SELECT id,user_id,label || '（已删除 #' || id || '）',is_primary,0,1 FROM deleted_devices;
CREATE VIEW IF NOT EXISTS usage_users AS
 SELECT id,username,enabled,0 AS deleted FROM users
 UNION ALL SELECT id,username || '（已删除 #' || id || '）',0,1 FROM deleted_users;
INSERT OR IGNORE INTO devices(user_id,label,is_primary)
 SELECT id,'默认设备',1 FROM users u WHERE NOT EXISTS (
 SELECT 1 FROM deleted_devices WHERE user_id=u.id AND is_primary=1);
`

const fetchSchema = `
CREATE TABLE IF NOT EXISTS device_fetches (
 user_id INTEGER NOT NULL, device_id INTEGER NOT NULL,
 client_ip TEXT NOT NULL, client_ua TEXT NOT NULL,
 last_seen_at DATETIME NOT NULL, first_seen_at DATETIME,
 fetch_count INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY (user_id,device_id,client_ip,client_ua)
);
CREATE INDEX IF NOT EXISTS idx_device_seen ON device_fetches(last_seen_at DESC);
INSERT OR IGNORE INTO device_fetches
 SELECT c.user_id,COALESCE(d.id,0),c.client_ip,c.client_ua,c.last_seen_at,c.first_seen_at,c.fetch_count
 FROM subscription_clients c LEFT JOIN usage_devices d ON c.user_id=d.user_id AND d.is_primary=1;
`

type Device struct {
	ID       int64  `json:"id"`
	Label    string `json:"label"`
	Enabled  bool   `json:"enabled"`
	Primary  bool   `json:"primary"`
	Token    string `json:"-"`
	UUID     string `json:"-"`
	Password string `json:"-"`
}

func (s *Store) attachDevices(users []User, idx map[int64]int) error {
	rows, err := s.userConn().Query(`SELECT d.user_id,d.id,d.label,d.enabled,d.is_primary,
 coalesce(d.token,u.sub_token),coalesce(d.uuid,u.xray_uuid),coalesce(d.password,u.hy2_password)
 FROM devices d JOIN users u ON u.id=d.user_id ORDER BY d.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d Device
		var uid int64
		if err := rows.Scan(&uid, &d.ID, &d.Label, &d.Enabled, &d.Primary, &d.Token, &d.UUID, &d.Password); err != nil {
			return err
		}
		if i, ok := idx[uid]; ok {
			users[i].Devices = append(users[i].Devices, d)
		}
	}
	return rows.Err()
}

func (u User) principal(d Device) User {
	u.Devices = nil
	u.DeviceID = d.ID
	u.Owner = u.Username
	u.Enabled = u.Enabled && d.Enabled
	u.SubToken = d.Token
	if !d.Primary {
		// Panel usernames cannot start with an underscore. Hysteria treats dots as nested keys.
		u.Username = fmt.Sprintf("_device-%d", d.ID)
		u.XrayUUID, u.Hy2Password = d.UUID, d.Password
		u.Routes = Routes{profile: u.Routes.profile}
	}
	return u
}

func (s *Store) Principals() ([]User, error) {
	users, err := s.ListUsers("", "")
	if err != nil {
		return nil, err
	}
	var out []User
	for _, u := range users {
		for _, d := range u.Devices {
			out = append(out, u.principal(d))
		}
	}
	return out, nil
}

func (s *Store) CreateDevice(uid int64, label string) error {
	_, err := s.userConn().Exec(`INSERT INTO devices(user_id,label,token,uuid,password) VALUES(?,?,?,?,?)`, uid, label, RandomHex(24), uuid.NewString(), RandomHex(24))
	return err
}

func (s *Store) UpdateDevice(uid, id int64, label *string, enabled *bool, renew bool) error {
	c := s.userConn()
	var primary bool
	if err := c.QueryRow("SELECT is_primary FROM devices WHERE user_id=? AND id=?", uid, id).Scan(&primary); err != nil {
		return err
	}
	if renew {
		if primary {
			r := Routes{profile: s.RouteConfig}
			if err := c.QueryRow("SELECT routes FROM users WHERE id=?", uid).Scan(&r); err != nil {
				return err
			}
			for tag := range r.UUIDs {
				r.UUIDs[tag] = uuid.NewString()
			}
			if r.Primary.Name != "" {
				r.Primary.Password = RandomHex(24)
			}
			if r.Secondary.Name != "" {
				r.Secondary.Password = RandomHex(24)
			}
			raw, err := json.Marshal(r)
			if err != nil {
				return err
			}
			if _, err = c.Exec("UPDATE users SET sub_token=?,xray_uuid=?,hy2_password=?,routes=? WHERE id=?", RandomHex(24), uuid.NewString(), RandomHex(24), string(raw), uid); err != nil {
				return err
			}
		} else if _, err := c.Exec("UPDATE devices SET token=?,uuid=?,password=? WHERE id=? AND user_id=?", RandomHex(24), uuid.NewString(), RandomHex(24), id, uid); err != nil {
			return err
		}
	}
	_, err := c.Exec("UPDATE devices SET label=coalesce(?,label),enabled=coalesce(?,enabled) WHERE id=? AND user_id=?", label, enabled, id, uid)
	return err
}

func (s *Store) DeleteDevice(uid, id int64) error {
	res, err := s.userConn().Exec("DELETE FROM devices WHERE user_id=? AND id=?", uid, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

func (s *Store) GetUserByToken(token string) (*User, error) {
	var u User
	u.Routes.profile = s.RouteConfig
	var d Device
	err := s.userConn().QueryRow(`SELECT u.id,u.username,u.display_name,u.xray_uuid,u.hy2_password,
 u.enabled,u.routes,d.id,d.is_primary,d.enabled,coalesce(d.uuid,''),coalesce(d.password,'')
 FROM devices d JOIN users u ON d.user_id=u.id
 WHERE d.token=? OR (d.is_primary=1 AND u.sub_token=?)`, token, token).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.XrayUUID, &u.Hy2Password, &u.Enabled, &u.Routes, &d.ID, &d.Primary, &d.Enabled, &d.UUID, &d.Password)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d.Token = token
	v := u.principal(d)
	return &v, nil
}

func (s *Store) DeviceToken(uid, did int64) (string, error) {
	var token string
	err := s.userConn().QueryRow(`SELECT coalesce(d.token,u.sub_token) FROM devices d JOIN users u ON u.id=d.user_id
 WHERE u.id=? AND d.id=? AND u.enabled=1 AND d.enabled=1`, uid, did).Scan(&token)
	return token, err
}
