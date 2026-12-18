package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"vpn-panel/internal/api"
	"vpn-panel/internal/auth"
	"vpn-panel/internal/collector"
	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
	"vpn-panel/internal/syncer"
)

func main() {
	cfgPath := flag.String("config", "", "path to config.yaml (required in production; omit only for local dev)")
	hashPw := flag.String("hash-password", "", "generate bcrypt hash for a password and exit")
	preview := flag.Bool("check-sync", false, "compare generated service configurations without applying them")
	flag.Parse()

	if *hashPw != "" {
		h, err := auth.HashPassword(*hashPw)
		if err != nil {
			log.Fatalf("hash password: %v", err)
		}
		fmt.Println(h)
		return
	}

	var cfg *config.Config
	if *cfgPath != "" {
		// Fail closed if an explicit config path is missing or unreadable
		var err error
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			log.Fatalf("load config %s: %v", *cfgPath, err)
		}
	} else {
		log.Printf("[dev] no -config flag passed -> starting in local dev mode (127.0.0.1:18080)")
		cfg = config.Default()
	}

	store, err := db.Open(cfg.Database.Path)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer store.Close()
	store.RouteConfig = cfg.Syncer.Routes

	if *preview {
		users, err := store.Principals()
		if err != nil {
			log.Fatal(err)
		}
		engine := syncer.New(cfg.Syncer, cfg.Sub, cfg.Collector.XrayBin, false)
		if err := engine.Apply(users, true, nil); err != nil {
			log.Fatal(err)
		}
		for i := range users {
			if _, err := engine.RenderClashSub(&users[i]); err != nil {
				log.Fatal(err)
			}
		}
		fmt.Println("configuration check passed")
		return
	}
	if cfg.Server.DevMode {
		seedDevDataIfEmpty(store)
	}

	authMgr := auth.NewManager(cfg.Auth, store, cfg.Server.SecureCookie)
	if authMgr.NeedsSetup() {
		log.Printf("[setup] ========================================================")
		log.Printf("[setup] ONE-TIME SETUP TOKEN: %s", authMgr.SetupToken())
		log.Printf("[setup] Open the panel and enter this token to create admin.")
		log.Printf("[setup] ========================================================")
	}

	guard := auth.NewGuard(store, cfg.Auth, cfg.Server.TrustedProxies)
	sched := collector.NewScheduler(cfg.Collector, store, cfg.Syncer.HysteriaService)
	syncEngine := syncer.New(cfg.Syncer, cfg.Sub, cfg.Collector.XrayBin, cfg.Server.DevMode)

	if cfg.Syncer.HysteriaAuthListen != "" {
		users, err := store.Principals()
		if err != nil {
			log.Fatal(err)
		}
		listener, err := syncEngine.StartAuth(cfg.Collector, users)
		if err != nil {
			log.Fatal(err)
		}
		defer listener.Close()
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var wg sync.WaitGroup
	if !cfg.Server.DevMode {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sched.Run(ctx)
		}()
	}

	srv := api.NewServer(cfg, store, authMgr, guard, sched, syncEngine)
	httpSrv := &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("[vpn-panel] listening on http://%s (dev_mode=%v, syncer=%v)", cfg.Server.ListenAddr, cfg.Server.DevMode, cfg.Syncer.Enabled)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)
	wg.Wait()
	log.Println("[vpn-panel] stopped cleanly")
}

func seedDevDataIfEmpty(store *db.Store) {
	users, err := store.ListUsers("", "")
	if err != nil || len(users) > 0 {
		return
	}
	u1, _ := store.CreateUser("demo-desktop", "示例电脑", "Desktop", 0)
	u2, _ := store.CreateUser("demo-phone", "示例手机", "Mobile", 100)
	u3, _ := store.CreateUser("demo-tablet", "示例平板", "Tablet", 50)

	now := time.Now()
	const GiB = int64(1024 * 1024 * 1024)
	if u1 != nil && u2 != nil && u3 != nil {
		daily := []struct {
			daysAgo int
			dl1     int64
			ul1     int64
			dl2     int64
			ul2     int64
		}{
			{6, 1 * GiB, 200 << 20, 400 << 20, 80 << 20},
			{5, 2 * GiB, 350 << 20, 600 << 20, 120 << 20},
			{4, 42 * GiB, 4 * GiB, 5 * GiB, 800 << 20},
			{3, 81 * GiB, 7 * GiB, 7 * GiB, 1 * GiB},
			{2, 900 << 20, 180 << 20, 300 << 20, 70 << 20},
			{1, 450 << 20, 110 << 20, 220 << 20, 50 << 20},
			{0, 950 << 20, 240 << 20, 340 << 20, 90 << 20},
		}
		for _, d := range daily {
			ts := now.AddDate(0, 0, -d.daysAgo)
			_ = store.RecordTraffic(ts, u1.ID, "xray-main", "entry-ws-secondary", d.ul1, d.dl1)
			_ = store.RecordTraffic(ts, u2.ID, "hysteria2", "hysteria2", d.ul2, d.dl2)
		}
		_ = store.RecordTraffic(now.AddDate(0, 0, -1), u3.ID, "xray-main", "entry-tcp", 120<<20, 1200<<20)
		_ = store.UpsertIPActivity(u1.ID, "192.0.2.11", "示例网络 A", "hy2-secondary", "ExampleClient/1.0", now)
		_ = store.UpsertIPActivity(u2.ID, "198.51.100.12", "示例网络 B", "entry-ws-secondary", "Shadowrocket/1000", now.Add(-2*time.Minute))
		_ = store.UpsertIPActivity(u3.ID, "203.0.113.13", "示例网络 A", "entry-tcp", "Shadowrocket/1000", now.Add(-3*time.Hour))
	}
}
