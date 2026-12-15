package db

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestMonitorTraffic(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, err := s.CreateUser("demo", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.CreateDevice(u.ID, "phone"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.Local)
	for i, up := range []int64{100, 200, 10} {
		if err = s.RecordDeviceTraffic(now.Add(time.Duration(i-1)*24*time.Hour), u.ID, 2, "x", "user:test", "x", up, up*2); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.RecordDeviceTraffic(now, u.ID, 1, "x", "user:demo", "x", 42, 10); err != nil {
		t.Fatal(err)
	}
	totals, e := s.DeviceTotals(now.Add(24 * time.Hour))
	if e != nil || len(totals) != 2 || totals[0].Total[0] != 42 || totals[1].Today[0] != 10 || totals[1].Month[1] != 220 || totals[1].Total[0] != 210 {
		t.Fatal(e, totals)
	}
	o := Observation{DeviceID: 2, Source: "hy-primary", IP: "192.0.2.1", Peers: 1}
	for _, sec := range []int{0, 15, 30, 120} {
		if err = s.Observe(now.Add(time.Duration(sec)*time.Second), 15*time.Second, []Observation{o}); err != nil {
			t.Fatal(err)
		}
	}
	rows, e := s.Observations()
	if e != nil || len(rows) != 2 || !rows[0].Active || rows[1].Active || rows[1].Seen-rows[1].Started != 30 {
		t.Fatal(rows, e)
	}
	if err = s.Observe(now.Add(150*time.Second), 15*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	rows, e = s.Observations()
	if e != nil || rows[0].Active {
		t.Fatal(e, rows)
	}
}

func TestMigrateLegacyDeviceDailyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(monitorSchema + `
 INSERT INTO device_daily VALUES (1,'2026-12-15','a',5,10),(1,'2026-12-15','b',2,4);
 CREATE TABLE traffic_samples(id INTEGER PRIMARY KEY, sampled_at DATETIME,user_id INTEGER, source TEXT,inbound_tag TEXT,uplink_bytes INTEGER,downlink_bytes INTEGER);
 INSERT INTO traffic_samples VALUES (1,'2026-12-15 00:01:00',1,'a','a',5,10);`)
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err = store.DB.Exec("UPDATE device_daily SET up=up+100"); err != nil {
		t.Fatal(err)
	}
	if err = store.migrate(); err != nil {
		t.Fatal(err)
	}
	var up, down, device int
	if err = store.DB.QueryRow("SELECT up,down FROM device_unallocated WHERE device_id=1").Scan(&up, &down); err != nil || up != 7 || down != 14 {
		t.Fatal(err, up, down)
	}
	if err = store.DB.QueryRow("SELECT device_id FROM traffic_samples WHERE id=1").Scan(&device); err != nil || device != 0 {
		t.Fatal(err, device)
	}
}
