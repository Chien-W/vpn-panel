package syncer

import (
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

func TestLegacyRoutes(t *testing.T) {
	user := db.User{Username: "owner", XrayUUID: "default", Routes: db.Routes{
		UUIDs:   map[string]string{"cdn": "cdn-id", "tcp": "tcp-id"},
		Primary: db.HyAccount{Name: "a", Password: "first"}, Secondary: db.HyAccount{Name: "b", Password: "second"}, Personal: true,
	}}
	dir := t.TempDir()
	tmpl := filepath.Join(dir, "clash.yaml")
	if err := os.WriteFile(tmpl, []byte(`{{.Account.UUID "cdn"}} {{.Account.UUID "tcp"}} {{(.Account.Hy false).Password}} {{(.Account.Hy true).Password}} {{if .Account.Routes.Personal}}private{{end}}`), 0600); err != nil {
		t.Fatal(err)
	}
	sy := New(config.SyncerConfig{}, config.SubConfig{TemplatePath: tmpl}, "", false)
	val, err := sy.RenderClashSub(&user)
	if err != nil || val != "cdn-id tcp-id first second private" {
		t.Fatal("owner render", err)
	}
	fresh := db.User{Username: "new", XrayUUID: "unique", Hy2Password: "pw"}
	val, err = sy.RenderClashSub(&fresh)
	if err != nil || strings.TrimSpace(val) != "unique unique pw pw" {
		t.Fatal("isolation", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte("auth: {type: userpass}\nacl: {rules: [{outbound: reject}]}"), &doc); err != nil {
		t.Fatal(err)
	}
	if err := configureHy(doc, []db.User{user, fresh}, config.DefaultRoutes()); err != nil {
		t.Fatal(err)
	}
	creds := doc["auth"].(map[string]any)["userpass"].(map[string]string)
	if len(creds) != 4 || creds["a"] != "first" || creds["b"] != "second" || creds["new-primary"] != "pw" {
		t.Fatal("credentials")
	}
	if err := configureHy(doc, []db.User{user}, config.DefaultRoutes()); err != nil {
		t.Fatal(err)
	}
	rules := doc["acl"].(map[string]any)["rules"].([]any)
	if len(rules) != 3 || rules[0].(map[string]any)["match"] != `auth.id == "b"` {
		t.Fatal("acl")
	}
}

func TestSyncPreviewAndRollback(t *testing.T) {
	d := t.TempDir()
	file := filepath.Join(d, "routes.json")
	ctl := filepath.Join(d, "xray")
	t.Setenv("PATH", d)
	t.Setenv("STATE", filepath.Join(d, "state"))
	script := []byte(`#!/bin/sh
set -eu
case "$1:$2" in
 run:-test) ;;
 api:inbounduser)
   printf '{"users":[{"email":"owner%s","account":{"id":"one"}}' '@vpn'
   if test -s "$STATE"; then printf ',{"email":"guest%s","account":{"id":"two"}}' '@vpn'; fi
   echo ']}';;
 api:adu) if test -z "${NO_CHANGE:-}"; then echo yes >"$STATE"; fi;;
 api:rmu) : >"$STATE";;
 *) exit 1;;
esac
`)
	if err := os.WriteFile(ctl, script, 0700); err != nil {
		t.Fatal(err)
	}
	start := `{"api":{"listen":"127.0.0.1:18080","services":["HandlerService"]},"inbounds":[{"tag":"entry","settings":{"clients":[{"id":"one","email":"owner` + "@vpn" + `","level":0}]}}]}`
	if err := os.WriteFile(file, []byte(start), 0600); err != nil {
		t.Fatal(err)
	}
	sy := New(config.SyncerConfig{Enabled: true, XrayMainConfig: file, XrayMainInboundTags: []string{"entry"}, XrayMainService: "fake"}, config.SubConfig{}, ctl, false)
	owner := db.User{Username: "owner", XrayUUID: "one", Enabled: true}
	guest := db.User{Username: "guest", XrayUUID: "two", Enabled: true}
	if err := sy.Apply([]db.User{owner}, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := sy.Apply([]db.User{guest}, true, nil); err == nil {
		t.Fatal("expected drift to block change")
	}
	both := []db.User{owner, guest}
	called := false
	err := sy.Apply(both, false, func() error { called = true; return os.ErrPermission })
	if !called || err == nil {
		t.Fatal("failed commit should roll back")
	}
	data, err := os.ReadFile(file)
	if err != nil || string(data) != start {
		t.Fatal("failed to restore config", err)
	}
	t.Setenv("NO_CHANGE", "yes")
	if err := sy.SyncAll(both); err == nil {
		t.Fatal("CLI success without adding the user must not commit")
	}
	if err := sy.Apply([]db.User{owner}, true, nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NO_CHANGE", "")
	if err := sy.SyncAll(both); err != nil {
		t.Fatal(err)
	}
	if err := sy.Apply(both, true, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateRouteProfile(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Syncer.Routes != config.DefaultRoutes() {
		t.Fatal("example and default profiles differ")
	}
	store, err := db.Open(filepath.Join(t.TempDir(), "profile.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pair := config.RoutePair{
		Primary:   config.Route{AccountSuffix: "-a", StorageKey: "One", Outbound: "out-a"},
		Secondary: config.Route{AccountSuffix: "-b", StorageKey: "Two", Outbound: "out-b"},
	}
	store.RouteConfig = pair
	u, err := store.CreateUser("example", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.DB.Exec(`UPDATE users SET routes='{"One":{"Name":"alias","Password":"fixture"}}' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err = store.CreateDevice(u.ID, "tablet"); err != nil {
		t.Fatal(err)
	}
	p, tx, err := store.BeginUserChange()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	users, err := p.Principals()
	if err != nil || len(users) != 2 {
		t.Fatal(len(users), err)
	}
	if users[0].Hy(false).Name != "alias" || users[0].Hy(true).Name != "example-b" || !strings.HasSuffix(users[1].Hy(false).Name, "-a") {
		t.Fatal("incorrect route aliases")
	}
	var doc map[string]any
	if err = yaml.Unmarshal([]byte("auth: {type: userpass}\nacl: {rules: [{outbound: reject}]}"), &doc); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err = configureHy(doc, users, pair); err != nil {
			t.Fatal(err)
		}
	}
	rules := doc["acl"].(map[string]any)["rules"].([]any)
	if rules[0].(map[string]any)["outbound"] != "out-b" || rules[2].(map[string]any)["outbound"] != "out-a" {
		t.Fatal("wrong outbounds")
	}
	if err := p.UpdateDevice(u.ID, users[0].DeviceID, nil, nil, true); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	users, err = store.Principals()
	if err != nil || users[0].Hy(false).Name != "alias" || users[0].Hy(false).Password == "fixture" {
		t.Fatal("profile lost on rotation", err)
	}
	check, err := store.GetUserByToken(users[1].SubToken)
	if err != nil || check == nil || check.Hy(true) != users[1].Hy(true) {
		t.Fatal("subscription profile mismatch", err)
	}
	store.RouteConfig = config.DefaultRoutes()
	if _, err := store.Principals(); err == nil {
		t.Fatal("incompatible credentials silently ignored")
	}
}
