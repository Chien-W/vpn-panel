package auth

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

type Guard struct {
	store          *db.Store
	cfg            config.AuthConfig
	trustedProxies map[string]bool

	mu      sync.Mutex
	windows map[string][]time.Time
}

func NewGuard(store *db.Store, authCfg config.AuthConfig, trustedProxies []string) *Guard {
	tp := make(map[string]bool, len(trustedProxies))
	for _, p := range trustedProxies {
		tp[strings.TrimSpace(p)] = true
	}
	g := &Guard{
		store:          store,
		cfg:            authCfg,
		trustedProxies: tp,
		windows:        make(map[string][]time.Time),
	}
	go g.gcLoop()
	return g
}

// ExtractClientIP trusts X-Real-IP / right-to-left X-Forwarded-For ONLY when RemoteAddr is a trusted proxy.
func (g *Guard) ExtractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !g.trustedProxies[host] {
		return host
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip := net.ParseIP(xri); ip != nil {
			return ip.String()
		}
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		// Walk right-to-left to skip trusted hops and prevent client-prepended XFF spoofing
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			if ip := net.ParseIP(cand); ip != nil {
				if !g.trustedProxies[ip.String()] {
					return ip.String()
				}
			}
		}
	}
	return host
}

// BucketKey normalizes IPv6 addresses to /64 subnet to prevent IPv6 host-rotation bypass.
func BucketKey(rawIP string) string {
	ip := net.ParseIP(rawIP)
	if ip == nil {
		return rawIP
	}
	if ip.To4() != nil {
		return ip.To4().String()
	}
	masked := ip.Mask(net.CIDRMask(64, 128))
	return masked.String() + "/64"
}

// CheckAllowed enforces persistent SQLite ban (fail-closed on DB error) + sliding-window rate limit.
func (g *Guard) CheckAllowed(rawIP string) (bool, time.Duration, string) {
	ok, wait, msg, _ := g.CheckAccess(rawIP)
	return ok, wait, msg
}

func (g *Guard) CheckAccess(rawIP string) (bool, time.Duration, string, string) {
	key := BucketKey(rawIP)
	now := time.Now()

	ban, err := g.store.GetIPBan(key)
	if err != nil {
		// Fail closed on database error
		return false, 30 * time.Second, "安全检查暂时不可用，请稍后重试", "auth_unavailable"
	}
	if ban != nil && ban.BannedUntil != nil && ban.BannedUntil.After(now) {
		rem := time.Until(*ban.BannedUntil)
		return false, rem, fmt.Sprintf("当前 IP 已被临时封禁，请 %d 分钟后再试", int(rem.Minutes())+1), "ip_banned"
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	hist := g.windows[key]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= g.cfg.RateLimitPerMin {
		g.windows[key] = kept
		wait := time.Until(kept[0].Add(time.Minute))
		if wait < time.Second {
			wait = time.Second
		}
		return false, wait, "请求过于频繁，请稍后再试", "rate_limited"
	}
	g.windows[key] = append(kept, now)
	return true, 0, "", ""
}

func (g *Guard) RecordFailure(rawIP, username, ua, reason string) (int, *time.Time) {
	key := BucketKey(rawIP)
	base := time.Duration(g.cfg.LockoutBaseMinutes) * time.Minute
	fails, until, err := g.store.RecordIPFailureAtomic(key, g.cfg.MaxFailuresPerIP, base)
	a := db.AuditEvent{Action: "auth.login", ClientIP: rawIP, Username: username, Reason: reason, UserAgent: ua}
	if reason == "invalid_setup_token_or_pw" {
		a.Action = "auth.setup"
	}
	if err == nil {
		a.Detail = fmt.Sprintf("该来源累计失败 %d 次", fails)
		if until != nil {
			a.Detail += "，封禁至 " + until.Format(time.RFC3339)
		}
	} else {
		log.Printf("login counter error: %v", err)
	}
	if err := g.store.RecordAudit(a); err != nil {
		log.Printf("login audit error: %v", err)
	}
	return fails, until
}

func (g *Guard) RecordSuccess(rawIP, username, ua string) {
	_ = g.store.ClearIPBan(BucketKey(rawIP))
	if err := g.store.RecordLoginAudit(rawIP, username, true, "ok", ua); err != nil {
		log.Printf("login audit error: %v", err)
	}
}

func (g *Guard) gcLoop() {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for range t.C {
		cutoff := time.Now().Add(-time.Minute)
		g.mu.Lock()
		for k, hist := range g.windows {
			kept := hist[:0]
			for _, ts := range hist {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(g.windows, k)
			} else {
				g.windows[k] = kept
			}
		}
		g.mu.Unlock()
	}
}
