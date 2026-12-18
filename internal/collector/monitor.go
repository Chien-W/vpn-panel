package collector

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"vpn-panel/internal/db"
)

type Monitor struct {
	At      int64              `json:"at"`
	Rates   map[int64][2]int64 `json:"rates"`
	Missing []string           `json:"missing"`
}

func (s *Scheduler) Monitor() Monitor {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.monitor
}

type counters map[string][2]int64

func (c counters) update(prev counters, m Monitor, u db.User, source, key string, b [2]int64, elapsed int64) {
	k := source + "\x00" + key
	c[k] = b
	if p, ok := prev[k]; ok && elapsed > 0 {
		v := m.Rates[u.DeviceID]
		for i, n := range b {
			if n >= p[i] {
				v[i] += (n - p[i]) / elapsed
			}
		}
		m.Rates[u.DeviceID] = v
	}
}

func xrayOnline(ctx context.Context, bin, server, source string, owners map[string]db.User) ([]db.Observation, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, bin, "api", "statsonlineiplist", "-s", server, "-all").Output()
	if err != nil {
		return nil, err
	}
	return parseXray(raw, source, owners)
}

func parseXray(raw []byte, source string, owners map[string]db.User) ([]db.Observation, error) {
	var result struct {
		Users []struct {
			Email string
			IPs   []struct{ IP string }
		}
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	var out []db.Observation
	for _, row := range result.Users {
		u, ok := owners[strings.TrimSuffix(row.Email, "@vpn")]
		if !ok {
			continue
		}
		for _, v := range row.IPs {
			if ip, err := netip.ParseAddr(strings.Trim(v.IP, "[]")); err == nil {
				out = append(out, db.Observation{DeviceID: u.DeviceID, Source: source, IP: ip.Unmap().String()})
			}
		}
	}
	return out, nil
}

func hyAddresses(ctx context.Context, unit string) map[string]map[string]string {
	if unit == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "journalctl", "-b", "-u", unit, "-n", "500", "--no-pager", "-o", "cat", "-g", "client (dis)?connected|server up and running").Output()
	if err != nil {
		return nil
	}
	return parseHyJournal(string(raw))
}

func parseHyJournal(raw string) map[string]map[string]string {
	active := map[string]map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		if strings.Contains(line, "server up and running") {
			clear(active)
			continue
		}
		i := strings.Index(line, "{")
		if i < 0 {
			continue
		}
		var event struct{ ID, Addr string }
		if json.Unmarshal([]byte(line[i:]), &event) != nil || event.ID == "" {
			continue
		}
		if strings.Contains(line[:i], "client disconnected") {
			delete(active[event.ID], event.Addr)
			continue
		}
		if !strings.Contains(line[:i], "client connected") {
			continue
		}
		host, _, err := net.SplitHostPort(event.Addr)
		ip, e := netip.ParseAddr(host)
		if err != nil || e != nil {
			continue
		}
		if active[event.ID] == nil {
			active[event.ID] = map[string]string{}
		}
		active[event.ID][event.Addr] = ip.Unmap().String()
	}
	return active
}

func hyObservations(online map[string]int, addresses map[string]map[string]string, owners map[string]db.User) []db.Observation {
	var out []db.Observation
	for id, n := range online {
		u, ok := owners[id]
		if n <= 0 || !ok {
			continue
		}
		route := "hy-primary"
		if name := u.Hy(true).Name; name == id || "s/"+name == id {
			route = "hy-secondary"
		}
		counts := map[string]int{}
		if len(addresses[id]) != n {
			counts[""] = n
		} else {
			for _, ip := range addresses[id] {
				counts[ip]++
			}
		}
		for ip, count := range counts {
			out = append(out, db.Observation{DeviceID: u.DeviceID, Source: route, IP: ip, Peers: count})
		}
	}
	return out
}
