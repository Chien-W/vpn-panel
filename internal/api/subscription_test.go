package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"vpn-panel/internal/auth"
	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
	"vpn-panel/internal/syncer"
)

func TestSubscriptionLifecycle(t *testing.T) {
	cfg := config.Default()
	cfg.Sub.TemplatePath = filepath.Join("..", "..", "deploy", "clash.template.yaml.example")
	store, err := db.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	u, err := store.CreateUser("example", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	engine := syncer.New(cfg.Syncer, cfg.Sub, "", false)
	guard := auth.NewGuard(store, cfg.Auth, cfg.Server.TrustedProxies)
	handler := NewServer(cfg, store, nil, guard, nil, engine).Handler()
	get := func(token string, want int) string {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/sub/"+token, nil)
		req.RemoteAddr = "127.0.0.1:8080"
		req.Header.Set("X-Real-IP", "192.0.2.42")
		req.Header.Set("User-Agent", "ExampleClient")
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
		if want == 200 && !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatal("missing no-store")
		}
		return w.Body.String()
	}
	body := get(u.SubToken, 200)
	var doc struct {
		Proxies []struct{ Password, UUID string }
	}
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Proxies) != 3 || doc.Proxies[2].UUID != u.XrayUUID || doc.Proxies[0].Password != "example-primary:"+u.Hy2Password || doc.Proxies[1].Password != "example-secondary:"+u.Hy2Password {
		t.Fatal("incorrect subscription credentials")
	}
	token, err := store.ResetSubToken(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	get(u.SubToken, 404)
	get(token, 200)
	enabled := false
	if err := store.UpdateUser(u.ID, nil, nil, &enabled, nil); err != nil {
		t.Fatal(err)
	}
	get(token, 404)
	list, err := store.ListIPActivities(5)
	if err != nil || len(list) != 1 || list[0].ClientIP != "192.0.2.42" || list[0].Online || list[0].ClientUA != "ExampleClient" || list[0].FetchCount != 2 || list[0].FirstSeenAt == nil {
		t.Fatal(list, err)
	}
}
