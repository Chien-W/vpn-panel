package db

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestNoDoubleCountingAndCheckpointDelta(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	u, err := store.CreateUser("alice", "Alice", "", 0)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	// Record user traffic (100 up / 200 down) AND inbound summary (user_id = 0, 100 up / 200 down)
	if err := store.RecordCumulativeTraffic(now, u.ID, "xray-main", "user:alice", "xray-main", 100, 200); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordCumulativeTraffic(now, 0, "xray-main", "inbound:entry-ws", "entry-ws", 100, 200); err != nil {
		t.Fatal(err)
	}

	// Subsequent cumulative poll (total 150 up / 350 down -> delta 50 / 150)
	if err := store.RecordCumulativeTraffic(now, u.ID, "xray-main", "user:alice", "xray-main", 150, 350); err != nil {
		t.Fatal(err)
	}
	// Simulated service restart (counter resets to 20 / 40 -> delta 20 / 40)
	if err := store.RecordCumulativeTraffic(now, u.ID, "xray-main", "user:alice", "xray-main", 20, 40); err != nil {
		t.Fatal(err)
	}

	pts, err := store.QueryDailyTraffic(1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 1 {
		t.Fatalf("expected 1 day, got %d", len(pts))
	}
	// Expected total: 100+50+20 = 170 up, 200+150+40 = 390 down (must NOT include user_id=0 inbound row!)
	if pts[0].UplinkBytes != 170 || pts[0].DownlinkBytes != 390 {
		t.Fatalf("unexpected totals: up=%d down=%d (want 170/390)", pts[0].UplinkBytes, pts[0].DownlinkBytes)
	}
}

func TestRouteMigrationAndRollback(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, err := s.CreateUser("owner", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`UPDATE users SET routes='{"UUIDs":{"cdn":"custom"},"Personal":true}'`); err != nil {
		t.Fatal(err)
	}
	copy, err := s.GetUserByToken(u.SubToken)
	if err != nil || copy.UUID("cdn") != "custom" || !copy.Routes.Personal {
		t.Fatal("routes", err)
	}
	pending, tx, err := s.BeginUserChange()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = pending.DeleteUser(u.ID); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	users, err := s.ListUsers("", "")
	if err != nil || len(users) != 1 || users[0].UUID("cdn") != "custom" {
		t.Fatal(err)
	}
}

func TestWeeklyTrafficCrossesYear(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2027, 1, 4, 16, 0, 0, 0, time.UTC)
	for _, day := range []string{"2026-12-27", "2026-12-28", "2027-01-01", "2027-01-03", "2027-01-04"} {
		if _, err := s.DB.Exec("INSERT INTO traffic_daily VALUES(?,1,'test',10,20)", day); err != nil {
			t.Fatal(err)
		}
	}
	pts, err := s.weeklyTraffic(now, 4, 0)
	if err != nil || len(pts) != 4 {
		t.Fatal(err)
	}
	if pts[0].UplinkBytes != 0 || pts[1].UplinkBytes != 10 || pts[2].UplinkBytes != 30 || pts[2].Label != "12/28–01/03" || pts[3].DownlinkBytes != 20 {
		t.Fatal(pts)
	}
}

func TestSubscriptionSources(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sources.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, err := s.CreateUser("test", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	ip := "192.0.2.5"
	_, err = s.DB.Exec("INSERT INTO user_ip_activity VALUES (?,?, '', 'sub-fetch','old',?,1)", u.ID, ip, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(); err != nil {
		t.Fatal(err)
	}
	for i, ua := range []string{"old", "tablet", "phone", "phone"} {
		if err := s.UpsertIPActivity(u.ID, ip, "", "sub-fetch", ua, now.Add(time.Duration(i+1)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrate(); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListIPActivities(100)
	if err != nil || len(list) != 3 {
		t.Fatal(len(list), err)
	}
	if list[0].Online || !list[0].LastSeenAt.Equal(now.Add(4*time.Minute)) || list[2].ClientUA != "old" || !list[2].LastSeenAt.Equal(now.Add(time.Minute)) {
		t.Fatal(list)
	}
	if list[0].FirstSeenAt == nil || !list[0].FirstSeenAt.Equal(now.Add(3*time.Minute)) || list[0].FetchCount != 2 ||
		list[2].FirstSeenAt != nil || list[2].FetchCount != 2 {
		t.Fatalf("incorrect fetch history %+v", list)
	}
	if n, err := s.SubscriptionIPCount(); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestUpgradeFetchHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sqlDB.Exec(`CREATE TABLE subscription_clients(
 user_id INTEGER NOT NULL,client_ip TEXT NOT NULL,client_ua TEXT NOT NULL,last_seen_at DATETIME NOT NULL,
 PRIMARY KEY(user_id,client_ip,client_ua));
 INSERT INTO subscription_clients VALUES(1,'192.0.2.1','browser','2026-01-01 00:00:00.000000000+08:00');`)
	sqlDB.Close()
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.migrate(); err != nil {
		t.Fatal(err)
	}
	rows, err := store.ListIPActivities(10)
	if err != nil || len(rows) != 1 || rows[0].FirstSeenAt != nil || rows[0].FetchCount != 1 || rows[0].LastSeenAt.Year() != 2026 {
		t.Fatal(rows, err)
	}
}

func TestSourcesAcrossPages(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.DB.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<101)
 INSERT INTO device_fetches(user_id,device_id,client_ip,client_ua,last_seen_at)
 SELECT 1,i,'192.0.2.3','client',CURRENT_TIMESTAMP FROM n`)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.UpsertIPActivity(1, "192.0.2.8", "", "other", "other", time.Now()); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSubscriptionSources()
	if err != nil || len(rows) != 101 || rows[100].DeviceID != 101 {
		t.Fatal(err, len(rows))
	}
}
