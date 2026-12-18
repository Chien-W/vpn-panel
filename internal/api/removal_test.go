package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpn-panel/internal/auth"
	"vpn-panel/internal/collector"
	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
	"vpn-panel/internal/syncer"
)

func TestRemovalLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	store, err := db.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { store.Close() }()
	cfg := config.Default()
	cfg.Sub.TemplatePath = filepath.Join("..", "..", "deploy", "clash.template.yaml.example")
	mgr := auth.NewManager(cfg.Auth, store, false)
	guard := auth.NewGuard(store, cfg.Auth, nil)
	sched := collector.NewScheduler(cfg.Collector, store, "")
	srv := NewServer(cfg, store, mgr, guard, sched, syncer.New(cfg.Syncer, cfg.Sub, "", false))
	session := mgr.CreateSession("operator", "192.0.2.1")
	send := func(method, url string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, url, nil)
		if want != 401 {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: session.ID})
		}
		if want != 403 {
			req.Header.Set("X-Requested-With", "vpn-panel")
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s status %d want %d", method, w.Code, want)
		}
		return w.Body.String()
	}
	if _, err = store.CreateUser("sample", "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err = store.CreateDevice(1, "tablet"); err != nil {
		t.Fatal(err)
	}
	if _, err = store.CreateUser("second", "", "", 0); err != nil {
		t.Fatal(err)
	}
	all, err := store.Principals()
	if err != nil || len(all) != 3 {
		t.Fatal("setup", err)
	}
	fetch := func(i, want int) string { return send("GET", "/sub/"+all[i].SubToken, want) }
	original := fetch(1, 200)
	now := time.Now()
	if err = store.RecordDeviceTraffic(now, 1, 1, "x", "entry", "x", 13, 29); err != nil {
		t.Fatal(err)
	}
	if err = store.Observe(now, time.Minute, []db.Observation{{DeviceID: 1, IP: "192.0.2.5"}}); err != nil {
		t.Fatal(err)
	}
	const devices = "/api/v1/users/1/devices/"
	send("DELETE", devices+"1", 401)
	send("DELETE", devices+"1", 403)
	send("DELETE", devices+"0", 400)
	send("DELETE", devices+"3", 404)
	cfg.Server.DevMode = false
	send("DELETE", devices+"1", 409)
	fetch(0, 200)
	cfg.Server.DevMode = true
	send("DELETE", devices+"1", 200)
	send("DELETE", devices+"1", 404)
	fetch(0, 404)
	send("POST", "/api/v1/users/1/reset-token", 404)
	if fetch(1, 200) != original {
		t.Fatal("sibling changed")
	}
	fetch(2, 200)
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = db.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	srv.store = store
	fetch(0, 404)
	if fetch(1, 200) != original {
		t.Fatal("restart changed sibling")
	}
	if err = store.Observe(now.Add(time.Minute), time.Minute, []db.Observation{{DeviceID: 1, IP: "192.0.2.5"}}); err != nil {
		t.Fatal(err)
	}
	sessions, err := store.Observations()
	if err != nil || len(sessions) != 1 || sessions[0].Active {
		t.Fatal("session left open")
	}
	send("DELETE", devices+"2", 200)
	fetch(1, 404)
	if !strings.Contains(send("GET", "/api/v1/users", 200), `"devices":[]`) {
		t.Fatal("missing empty device list")
	}
	if err = store.CreateDevice(1, "tablet"); err != nil {
		t.Fatal(err)
	}
	remaining, err := store.Principals()
	if err != nil || len(remaining) != 2 || remaining[0].DeviceID <= 3 {
		t.Fatal("new device missing", err)
	}
	fresh, err := store.DeviceToken(1, remaining[0].DeviceID)
	if err != nil || fresh == all[1].SubToken {
		t.Fatal("credential reused", err)
	}
	send("DELETE", "/api/v1/users/1", 200)
	send("GET", "/sub/"+fresh, 404)
	fetch(2, 200)
	if _, err = store.CreateUser("sample", "", "", 0); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Principals()
	if err != nil || len(rows) != 2 || rows[0].DeviceID != 3 || rows[1].DeviceID <= remaining[0].DeviceID {
		t.Fatal("unexpected live credentials", err)
	}
	totals, err := store.DeviceTotals(now)
	if err != nil || len(totals) != 5 || !totals[0].Deleted || totals[0].Total[0] != 13 {
		t.Fatal("lost archived usage", err)
	}
	users, err := store.UserTotals(now)
	if err != nil || len(users) != 3 || !users[0].Deleted || users[0].Total[1] != 29 || users[2].Total[1] != 0 {
		t.Fatal("totals mixed", err)
	}
	for _, pair := range [][2]int64{{0, 0}, {1, 0}, {1, 1}} {
		hours, e := store.SampleHours(now, now, pair[0], pair[1])
		if e != nil || len(hours) != 1 || hours[0].DownlinkBytes != 29 {
			t.Fatal("lost hourly usage", pair, e)
		}
	}
	send("GET", "/api/v1/traffic?device_id=1&user_id=1", 200)
	send("GET", "/api/v1/traffic?device_id=1&user_id=2", 400)
	logs, err := store.AuditPage("device", "1", "", 0, 20)
	if err != nil || len(logs) != 2 || logs[1].Action != "device.delete" || !strings.Contains(logs[1].Target, "默认设备") {
		t.Fatal("missing deletion audit", err)
	}
}
