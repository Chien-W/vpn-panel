package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"vpn-panel/internal/auth"
	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

func TestAuditLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE login_audits(id INTEGER PRIMARY KEY AUTOINCREMENT,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 client_ip TEXT NOT NULL,username TEXT NOT NULL,success INTEGER NOT NULL,reason TEXT NOT NULL,user_agent TEXT NOT NULL);
 INSERT INTO login_audits(client_ip,username,success,reason,user_agent) VALUES('192.0.2.3','old',0,'invalid_credentials','legacy');`)
	if err != nil {
		t.Fatal(err)
	}
	if err = legacy.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := config.Default()
	mgr := auth.NewManager(cfg.Auth, store, false)
	guard := auth.NewGuard(store, cfg.Auth, nil)
	h := NewServer(cfg, store, mgr, guard, nil, nil).Handler()
	sess := mgr.CreateSession("operator", "192.0.2.1")
	send := func(method, path, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/"+path, strings.NewReader(body))
		req.Header.Set("X-Requested-With", "vpn-panel")
		req.Header.Set("User-Agent", "audit test https://example.org/sub/secret")
		req.Header.Set("X-Forwarded-For", "203.0.113.80")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: got %d want %d", method, path, w.Code, want)
		}
		return w.Body.String()
	}
	get := func(query string) []db.AuditEvent {
		t.Helper()
		var result struct{ Audits []db.AuditEvent }
		if err := json.Unmarshal([]byte(send("GET", "security/audits?"+query, "", 200)), &result); err != nil {
			t.Fatal(err)
		}
		return result.Audits
	}
	if a := get(""); len(a) != 1 || a[0].Action != "auth.login" || a[0].Reason != "invalid_credentials" {
		t.Fatal("legacy login was not preserved")
	}
	send("POST", "users", `{"username":"alice","note":"private-note"}`, 201)
	send("POST", "users", `{"username":"alice"}`, 409)
	send("POST", "users/1/devices", `{"label":"tablet"}`, 200)
	send("POST", "users/1/devices", `{"label":"tablet"}`, 409)
	principals, err := store.Principals()
	if err != nil || len(principals) != 2 {
		t.Fatal("missing principals", err)
	}
	users, err := store.ListUsers("", "")
	if err != nil {
		t.Fatal(err)
	}
	listed, _ := json.Marshal(publicUsers(users))
	if strings.Contains(string(listed), "sub_token") {
		t.Fatal("list exposed subscription token")
	}
	link := send("POST", "users/1/devices/2/link", "", 200)
	if !strings.Contains(link, principals[1].SubToken) {
		t.Fatal("wrong device link")
	}
	send("PATCH", "users/1/devices/2", `{"renew":true}`, 200)
	send("PATCH", "users/1/devices/2", `{"enabled":false}`, 200)
	send("POST", "users/1/devices/2/link", "", 409)
	send("PATCH", "users/1/devices/2", `{"label":"ipad"}`, 200)
	send("PATCH", "users/1", `{"enabled":false}`, 200)
	send("POST", "users/1/reset-token", "", 200)
	send("DELETE", "users/1", "", 200)
	send("DELETE", "users/1", "", 500)
	events := get("q=ALICE&status=1")
	want := []string{"user.delete", "sub.reset", "user.disable", "device.rename", "device.disable", "sub.renew", "sub.view", "sub.create", "device.create", "sub.create", "user.create"}
	if len(events) != len(want) {
		t.Fatalf("got %d events, want %d", len(events), len(want))
	}
	for i, a := range events {
		if a.Action != want[i] || a.Username != "operator" || a.ClientIP != "192.0.2.1" || !a.Success || a.Detail == "" {
			t.Fatalf("unexpected event %d %s", i, a.Action)
		}
	}
	if a := get("category=sub&status=1&q=tablet"); len(a) != 3 {
		t.Fatalf("subscription events %d", len(a))
	}
	if a := get("category=user&status=0"); len(a) != 2 || a[0].Reason != "not_found" || a[1].Reason != "duplicate_user" {
		t.Fatal("failed user events")
	}
	if a := get("category=device&status=0"); len(a) != 1 || a[0].Reason != "duplicate_device" {
		t.Fatal("failed device event")
	}
	raw := send("GET", "security/audits", "", 200)
	for _, v := range principals {
		for _, secret := range []string{v.SubToken, v.XrayUUID, v.Hy2Password, "private-note", "/sub/secret"} {
			if strings.Contains(raw, secret) {
				t.Fatal("secret in audit event")
			}
		}
	}
	_, err = store.DB.Exec(`CREATE TRIGGER fail_audit BEFORE INSERT ON login_audits WHEN NEW.action='sub.create' BEGIN SELECT RAISE(ABORT,'test rollback'); END`)
	if err != nil {
		t.Fatal(err)
	}
	send("POST", "users", `{"username":"rollback"}`, 409)
	if a := get("q=rollback"); len(a) != 1 || a[0].Success || a[0].Reason != "audit_failed" || a[0].Detail != "" {
		t.Fatal("incorrect rollback log")
	}
	if u, err := store.ListUsers("", ""); err != nil || len(u) != 0 {
		t.Fatal("mutation committed after audit failure", err)
	}
	if err := mgr.SetupInitialAdmin(mgr.SetupToken(), "operator", "test-passphrase"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"operator", "nobody"} {
		reply := send("POST", "auth/login", fmt.Sprintf(`{"username":%q,"password":"invalid-test-password"}`, name), 401)
		if !strings.Contains(reply, "用户名或密码错误") {
			t.Fatal("public login revealed specific reason")
		}
	}
	if a := get("category=auth&status=0"); len(a) != 3 || a[0].Reason != "unknown_admin" || a[1].Reason != "wrong_password" {
		t.Fatal("credential reasons")
	}
	for i := 0; i < 51; i++ {
		if err := store.RecordLoginAudit("192.0.2.4", "pager", true, "ok", ""); err != nil {
			t.Fatal(err)
		}
	}
	page := get("q=pager")
	if len(page) != 50 {
		t.Fatal("page size")
	}
	if next := get(fmt.Sprintf("q=pager&before=%d", page[49].ID)); len(next) != 1 || next[0].ID >= page[49].ID {
		t.Fatal("cursor")
	}
	send("POST", "auth/logout", "", 200)
	send("GET", "security/audits", "", 401)
}
