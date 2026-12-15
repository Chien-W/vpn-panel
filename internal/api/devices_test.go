package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"vpn-panel/internal/auth"
	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
	"vpn-panel/internal/syncer"
)

func TestDeviceAccess(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	owner, err := store.CreateUser("owner", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Sub.TemplatePath = filepath.Join("..", "..", "deploy", "clash.template.yaml.example")
	s := NewServer(cfg, store, nil, auth.NewGuard(store, cfg.Auth, nil), nil, syncer.New(cfg.Syncer, cfg.Sub, "", false))
	update := func(method, id, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, "/", strings.NewReader(body))
		req.SetPathValue("id", "1")
		req.SetPathValue("device", id)
		w := httptest.NewRecorder()
		s.handleDevice(w, req)
		if w.Code != want {
			t.Fatalf("device status %d, expected %d", w.Code, want)
		}
	}
	fetch := func(token string, want int) string {
		t.Helper()
		req := httptest.NewRequest("GET", "/sub/"+token, nil)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("subscription status %d, expected %d", w.Code, want)
		}
		return w.Body.String()
	}
	orig := fetch(owner.SubToken, 200)
	update("POST", "", `{"label":"phone"}`, 200)
	update("POST", "", `{"label":"phone"}`, 409)
	update("PATCH", "99", `{"enabled":false}`, 409)
	states := func() []db.User {
		p, e := store.Principals()
		if e != nil || len(p) != 2 {
			t.Fatal("missing devices", e)
		}
		return p
	}
	a, b := states()[0], states()[1]
	if a.SubToken == b.SubToken || a.XrayUUID == b.XrayUUID || a.Hy2Password == b.Hy2Password || a.ID != b.ID ||
		b.Owner != "owner" || strings.Contains(b.Hy(false).Name, ".") {
		t.Fatal("device isolation")
	}
	sub := fetch(b.SubToken, 200)
	if strings.Contains(sub, a.XrayUUID) || strings.Contains(sub, a.Hy2Password) || !strings.Contains(sub, b.XrayUUID) || !strings.Contains(sub, b.Hy2Password) {
		t.Fatal("credential crossover")
	}
	records, err := store.ListIPActivities(10)
	if err != nil || len(records) != 2 || records[0].DeviceID == records[1].DeviceID {
		t.Fatal("same IP/UA merged devices")
	}
	users, _ := store.ListUsers("", "")
	raw, _ := json.Marshal(users)
	if strings.Contains(string(raw), b.Hy2Password) || strings.Contains(string(raw), b.XrayUUID) {
		t.Fatal("credential leak")
	}
	update("PATCH", "2", `{"enabled":false}`, 200)
	fetch(b.SubToken, 404)
	if states()[1].Enabled || fetch(a.SubToken, 200) != orig {
		t.Fatal("disable isolation")
	}
	for _, en := range []bool{false, true} {
		if err := store.UpdateUser(1, nil, nil, &en, nil); err != nil {
			t.Fatal(err)
		}
		if states()[0].Enabled != en || states()[1].Enabled {
			t.Fatal("account toggle changed device state")
		}
	}
	update("PATCH", "2", `{"enabled":true,"renew":true}`, 200)
	fetch(b.SubToken, 404)
	c := states()[1]
	if b.Hy2Password == c.Hy2Password || b.XrayUUID == c.XrayUUID || fetch(c.SubToken, 200) == sub {
		t.Fatal("rotation")
	}
	update("PATCH", "1", `{"enabled":false}`, 200)
	fetch(owner.SubToken, 404)
	fetch(c.SubToken, 200)
}
