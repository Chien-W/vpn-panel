package collector

import (
	"context"
	"log"
	"sync"
	"time"

	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

type Scheduler struct {
	cfg   config.CollectorConfig
	store *db.Store
	hy2   *Hy2Client

	mu          sync.RWMutex
	onlineUsers map[string]int
	monitor     Monitor
	previous    counters
	hyUnit      string
}

func NewScheduler(cfg config.CollectorConfig, store *db.Store, unit string) *Scheduler {
	return &Scheduler{
		cfg: cfg, hyUnit: unit,
		store:       store,
		hy2:         NewHy2Client(cfg.HysteriaAPIURL, cfg.HysteriaSecret),
		onlineUsers: make(map[string]int),
	}
}

func (s *Scheduler) OnlineSnapshot() map[string]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make(map[string]int, len(s.onlineUsers))
	for k, v := range s.onlineUsers {
		cp[k] = v
	}
	return cp
}

func (s *Scheduler) Run(ctx context.Context) {
	interval := time.Duration(s.cfg.IntervalSeconds) * time.Second
	if interval < 15*time.Second {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	pruneTicker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	defer pruneTicker.Stop()

	s.collectOnce(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.collectOnce(ctx)
		case <-pruneTicker.C:
			if err := s.store.PruneOldRecords(); err != nil {
				log.Printf("[collector] prune subscription sources: %v", err)
			}
		}
	}
}

func (s *Scheduler) collectOnce(ctx context.Context) {
	now := time.Now()
	users, err := s.store.Principals()
	if err != nil {
		log.Printf("[collector] list users: %v", err)
		return
	}
	xr, hy := map[string]db.User{}, map[string]db.User{}
	for _, u := range users {
		xr[u.Username] = u
		hy[u.Hy(false).Name] = u
		hy[u.Hy(true).Name] = u
		hy["p/"+u.Hy(false).Name] = u
		hy["s/"+u.Hy(true).Name] = u
	}
	m := Monitor{At: now.Unix(), Rates: map[int64][2]int64{}}
	next := counters{}
	var items []db.Observation
	record := func(u db.User, source, key string, b [2]int64) {
		if u.DeviceID == 0 {
			return
		}
		next.update(s.previous, m, u, source, key, b, m.At-s.monitor.At)
		if err := s.store.RecordDeviceTraffic(now, u.ID, u.DeviceID, source, "user:"+key, source, b[0], b[1]); err != nil {
			m.Missing = append(m.Missing, "流量存储")
			log.Printf("[collector] device stats: %v", err)
		}
	}
	for _, api := range s.cfg.XrayAPIs {
		if res, e := QueryXrayStats(ctx, s.cfg.XrayBin, api.Server, false); e == nil {
			for name, b := range res.UserTraffic {
				record(xr[name], api.Name, name, b)
			}
			for tag, b := range res.InboundTraffic {
				if err := s.store.RecordCumulativeTraffic(now, 0, api.Name, "inbound:"+tag, tag, b[0], b[1]); err != nil {
					log.Printf("[collector] inbound stats: %v", err)
				}
			}
		} else {
			m.Missing = append(m.Missing, api.Name+" 流量")
		}
		if ips, e := xrayOnline(ctx, s.cfg.XrayBin, api.Server, api.Name, xr); e == nil {
			items = append(items, ips...)
		} else {
			m.Missing = append(m.Missing, api.Name+" 在线状态")
		}
	}
	if traffic, e := s.hy2.FetchTraffic(ctx, false); e == nil {
		for id, b := range traffic {
			record(hy[id], "hysteria2", id, b)
		}
	} else {
		m.Missing = append(m.Missing, "Hysteria2 流量")
	}

	onlineUsers := map[string]int{}
	if online, e := s.hy2.FetchOnline(ctx); e == nil {
		for id, n := range online {
			if u, ok := hy[id]; ok && n > 0 {
				onlineUsers[u.Owner] += n
			}
		}
		if len(onlineUsers) > 0 {
			items = append(items, hyObservations(online, hyAddresses(ctx, s.hyUnit), hy)...)
		}
	} else {
		m.Missing = append(m.Missing, "Hysteria2 在线状态")
	}
	if ctx.Err() != nil {
		return
	}
	interval := time.Duration(max(15, s.cfg.IntervalSeconds)) * time.Second
	if err := s.store.Observe(now, interval, items); err != nil {
		m.Missing = append(m.Missing, "连接历史")
		log.Printf("[collector] observe: %v", err)
	}
	s.previous = next
	s.mu.Lock()
	s.monitor = m
	s.onlineUsers = onlineUsers
	s.mu.Unlock()
}
