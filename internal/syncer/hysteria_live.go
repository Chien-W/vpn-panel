package syncer

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

type account struct{ ID, Key string }
type accounts map[string]account
type hyLive struct {
	current            atomic.Pointer[accounts]
	endpoint, statsKey string
}

func credentials(users []db.User) (accounts, error) {
	out := accounts{}
	for _, u := range users {
		if !u.Enabled {
			continue
		}
		for _, secondary := range []bool{false, true} {
			a := u.Hy(secondary)
			prefix := "p/"
			if secondary {
				prefix = "s/"
			}
			if a.Name == "" || strings.Contains(a.Name, ":") || a.Password == "" || out[a.Name].ID != "" {
				return nil, errors.New("invalid or duplicate Hysteria2 account")
			}
			out[a.Name] = account{prefix + a.Name, a.Password}
		}
	}
	return out, nil
}

// The callback has a separate loopback listener. Never mount it on the panel mux.
func (h *hyLive) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/auth" || r.URL.RawQuery != "" {
		w.WriteHeader(404)
		return
	}
	var req struct{ Auth string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
		w.WriteHeader(400)
		return
	}
	name, key, sep := strings.Cut(req.Auth, ":")
	a, found := (*h.current.Load())[name]
	ok := found && sep && subtle.ConstantTimeCompare([]byte(key), []byte(a.Key)) == 1
	if !ok {
		a.ID = ""
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": ok, "id": a.ID})
}

func (s *Syncer) StartAuth(c config.CollectorConfig, users []db.User) (*http.Server, error) {
	if err := s.checkHy(); err != nil {
		return nil, err
	}
	u, err := url.Parse(c.HysteriaAPIURL)
	if err != nil || u.Scheme != "http" || !local(u.Host) || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" || c.HysteriaSecret == "" {
		return nil, errors.New("Hysteria2 统计接口必须使用本机地址和认证密钥")
	}
	all, err := credentials(users)
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", s.cfg.HysteriaAuthListen)
	if err != nil {
		return nil, err
	}
	h := &hyLive{endpoint: "http://" + u.Host, statsKey: c.HysteriaSecret}
	h.current.Store(&all)
	srv := &http.Server{Handler: h, ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	s.hy = h
	go func() {
		if e := srv.Serve(l); e != nil && !errors.Is(e, http.ErrServerClosed) {
			log.Printf("Hysteria2 auth listener stopped: %v", e)
		}
	}()
	return srv, nil
}

func (h *hyLive) kick(ids []string) error {
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, h.endpoint+"/kick", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", h.statsKey)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("Hysteria2 kick unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("Hysteria2 kick failed (%d)", resp.StatusCode)
	}
	return nil
}

func (h *hyLive) prepare(users []db.User) (func(bool), error) {
	next, err := credentials(users)
	if err != nil {
		return nil, err
	}
	old := h.current.Load()
	if maps.Equal(*old, next) {
		return nil, nil
	}
	allowed := maps.Clone(*old)
	var revoked []string
	for name, a := range *old {
		if next[name] != a {
			delete(allowed, name)
			revoked = append(revoked, a.ID)
		}
	}
	if len(revoked) > 0 {
		// Refuse reconnects before asking the server to kick existing sessions.
		h.current.Store(&allowed)
		if err = h.kick(revoked); err != nil {
			h.current.Store(old)
			return nil, err
		}
	}
	return func(ok bool) {
		if ok {
			h.current.Store(&next)
		} else {
			h.current.Store(old)
		}
	}, nil
}
