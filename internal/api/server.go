package api

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vpn-panel/internal/auth"
	"vpn-panel/internal/collector"
	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
	"vpn-panel/internal/syncer"
	"vpn-panel/web"
)

var validUsernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)

type Server struct {
	cfg       *config.Config
	store     *db.Store
	authMgr   *auth.Manager
	guard     *auth.Guard
	scheduler *collector.Scheduler
	syncer    *syncer.Syncer
	mux       *http.ServeMux
}

func NewServer(cfg *config.Config, store *db.Store, authMgr *auth.Manager, guard *auth.Guard, sched *collector.Scheduler, sync *syncer.Syncer) *Server {
	s := &Server{
		cfg:       cfg,
		store:     store,
		authMgr:   authMgr,
		guard:     guard,
		scheduler: sched,
		syncer:    sync,
		mux:       http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.securityHeaders(s.mux)
}

func (s *Server) routes() {
	// Public endpoints
	s.mux.HandleFunc("POST /api/v1/auth/setup", s.handleSetup)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/me", s.handleMe)
	s.mux.HandleFunc("GET /sub/{token}", s.handleClashSub)

	// Protected API endpoints
	s.mux.Handle("GET /api/v1/overview", s.requireAuth(http.HandlerFunc(s.handleOverview)))
	s.mux.Handle("GET /api/v1/traffic", s.requireAuth(http.HandlerFunc(s.handleTraffic)))
	s.mux.Handle("GET /api/v1/online", s.requireAuth(http.HandlerFunc(s.handleOnline)))
	s.mux.Handle("POST /api/v1/users/{id}/devices", s.manage("device.create", s.handleDevice))
	s.mux.Handle("PATCH /api/v1/users/{id}/devices/{device}", s.manage("device.update", s.handleDevice))
	s.mux.Handle("DELETE /api/v1/users/{id}/devices/{device}", s.manage("device.delete", s.handleDeleteDevice))
	s.mux.Handle("POST /api/v1/users/{id}/devices/{device}/link", s.manage("sub.view", s.handleDeviceLink))
	s.mux.Handle("GET /api/v1/users", s.requireAuth(http.HandlerFunc(s.handleListUsers)))
	s.mux.Handle("POST /api/v1/users", s.manage("user.create", s.handleCreateUser))
	s.mux.Handle("PATCH /api/v1/users/{id}", s.manage("user.update", s.handleUpdateUser))
	s.mux.Handle("POST /api/v1/users/{id}/reset-token", s.manage("sub.reset", s.handleResetToken))
	s.mux.Handle("DELETE /api/v1/users/{id}", s.manage("user.delete", s.handleDeleteUser))
	s.mux.Handle("GET /api/v1/security/audits", s.requireAuth(http.HandlerFunc(s.handleSecurityAudits)))
	s.mux.Handle("DELETE /api/v1/security/bans/{ip}", s.manage("security.unban", s.handleUnbanIP))

	// Embedded SPA static frontend
	distFS, _ := fs.Sub(web.DistFS, "dist")
	s.mux.Handle("GET /", http.FileServer(http.FS(distFS)))
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func requireCSRFHeader(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Requested-With") != "vpn-panel" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing csrf header"})
		return false
	}
	return true
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.authMgr.GetSession(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "请先登录"})
			return
		}
		if r.Method == http.MethodPost || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
			if !requireCSRFHeader(w, r) {
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	failed := func(reason string) {
		s.recordEvent(db.AuditEvent{Action: "auth.setup", ClientIP: s.guard.ExtractClientIP(r), Username: "—", Reason: reason, UserAgent: r.UserAgent()})
	}
	if !requireCSRFHeader(w, r) {
		failed("missing_header")
		return
	}
	ip := s.guard.ExtractClientIP(r)
	ua := r.UserAgent()
	if ok, retryAfter, msg, reason := s.guard.CheckAccess(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		failed(reason)
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": msg})
		return
	}
	if !s.authMgr.NeedsSetup() {
		failed("already_initialized")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "管理员账号已初始化，无法重复设置"})
		return
	}
	var req struct {
		SetupToken string `json:"setup_token"`
		Username   string `json:"username"`
		Password   string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		failed("invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !validUsernameRe.MatchString(req.Username) {
		failed("invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "用户名需为 2-32 位小写字母、数字、下划线或短横线"})
		return
	}
	if err := s.authMgr.SetupInitialAdmin(strings.TrimSpace(req.SetupToken), req.Username, req.Password); err != nil {
		s.guard.RecordFailure(ip, req.Username, ua, "invalid_setup_token_or_pw")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	_ = s.store.ClearIPBan(auth.BucketKey(ip))
	s.recordEvent(db.AuditEvent{Action: "auth.setup", Username: req.Username, ClientIP: ip, Success: true, Reason: "ok", UserAgent: ua})
	sess := s.authMgr.CreateSession(req.Username, ip)
	s.authMgr.SetSessionCookie(w, sess)
	writeJSON(w, http.StatusCreated, map[string]any{
		"username":   sess.Username,
		"expires_at": sess.ExpiresAt,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	failed := func(reason string) {
		s.recordEvent(db.AuditEvent{Action: "auth.login", ClientIP: s.guard.ExtractClientIP(r), Username: "—", Reason: reason, UserAgent: r.UserAgent()})
	}
	if !requireCSRFHeader(w, r) {
		failed("missing_header")
		return
	}
	ip := s.guard.ExtractClientIP(r)
	ua := r.UserAgent()

	if ok, retryAfter, msg, reason := s.guard.CheckAccess(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		failed(reason)
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":       msg,
			"retry_after": int(retryAfter.Seconds()) + 1,
		})
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		failed("invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	uname := strings.ToLower(strings.TrimSpace(req.Username))
	if reason := s.authMgr.CredentialResult(uname, req.Password); reason != "ok" {
		fails, bannedUntil := s.guard.RecordFailure(ip, uname, ua, reason)
		rem := s.cfg.Auth.MaxFailuresPerIP - (fails % s.cfg.Auth.MaxFailuresPerIP)
		msg := "用户名或密码错误"
		if bannedUntil != nil {
			msg = "连续失败次数过多，当前 IP 已被临时封禁"
		} else if rem > 0 && fails < s.cfg.Auth.MaxFailuresPerIP {
			msg = "用户名或密码错误（剩余尝试次数：" + strconv.Itoa(rem) + "）"
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": msg})
		return
	}

	s.guard.RecordSuccess(ip, uname, ua)
	sess := s.authMgr.CreateSession(uname, ip)
	s.authMgr.SetSessionCookie(w, sess)
	writeJSON(w, http.StatusOK, map[string]any{
		"username":   sess.Username,
		"expires_at": sess.ExpiresAt,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !requireCSRFHeader(w, r) {
		return
	}
	if sess, ok := s.authMgr.GetSession(r); ok {
		s.authMgr.DeleteSession(sess.ID)
		s.recordEvent(db.AuditEvent{Action: "auth.logout", Username: sess.Username, ClientIP: s.guard.ExtractClientIP(r), Success: true, Reason: "ok", UserAgent: r.UserAgent()})
	}
	s.authMgr.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	if s.authMgr.NeedsSetup() {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"authenticated": false,
			"needs_setup":   true,
		})
		return
	}
	sess, ok := s.authMgr.GetSession(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"authenticated": false,
			"needs_setup":   false,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"needs_setup":   false,
		"username":      sess.Username,
		"client_ip":     sess.ClientIP,
		"expires_at":    sess.ExpiresAt,
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	today := now.Format("2006-01-02")
	monthPrefix := now.Format("2006-01")

	users, _ := s.store.ListUsers(today, monthPrefix)
	days7, _ := s.store.QueryDailyTraffic(7, 0)
	inbounds, _ := s.store.QueryInboundBreakdown(7)
	ips, _ := s.store.ListIPActivities(50)
	sys := collector.ReadSystemStats(s.cfg.Server.DevMode, s.cfg.Syncer)

	var todayDL, todayUL, weekDL, weekUL int64
	for _, u := range users {
		todayDL += u.TodayDownBytes
		todayUL += u.TodayUpBytes
	}
	for _, p := range days7 {
		weekDL += p.DownlinkBytes
		weekUL += p.UplinkBytes
	}

	onlineSet := map[string]bool{}
	for name := range s.scheduler.OnlineSnapshot() {
		onlineSet[name] = true
	}
	for _, a := range ips {
		if a.Online {
			onlineSet[a.Username] = true
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"system":           sys,
		"online_users":     len(onlineSet),
		"interval_seconds": max(15, s.cfg.Collector.IntervalSeconds),
		"total_users":      len(users),
		"today_down_bytes": todayDL,
		"today_up_bytes":   todayUL,
		"week_down_bytes":  weekDL,
		"week_up_bytes":    weekUL,
		"inbounds":         inbounds,
		"users":            publicUsers(users),
	})
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	s.trafficRange(w, r, time.Now())
}

func (s *Server) handleOnline(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListSubscriptionSources()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	now := time.Now()
	users, err := s.store.UserTotals(now)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "无法读取用户流量"})
		return
	}
	devices, err := s.store.DeviceTotals(now)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "无法读取设备流量"})
		return
	}
	sessions, err := s.store.Observations()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "无法读取连接记录"})
		return
	}
	all := append([]db.IPActivity{}, list...)
	for _, v := range sessions {
		all = append(all, db.IPActivity{ClientIP: v.IP})
	}
	addRegions(filepath.Dir(s.cfg.Database.Path), all)
	for i := range sessions {
		row := all[len(list)+i]
		sessions[i].Geo, sessions[i].ISP, sessions[i].Self = row.GeoLabel, row.ISP, row.Self
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, 200, map[string]any{"sessions": all[:len(list)], "source_now_ms": now.UnixMilli(), "subscription_ips": db.DistinctSourceIPs(list), "hy2_online_users": len(s.scheduler.OnlineSnapshot()),
		"monitor": s.scheduler.Monitor(), "user_totals": users, "devices": devices, "connections": sessions, "interval": max(15, s.cfg.Collector.IntervalSeconds)})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	users, err := s.store.ListUsers(now.Format("2006-01-02"), now.Format("2006-01"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	onlineMap := s.scheduler.OnlineSnapshot()
	for i := range users {
		if users[i].Devices == nil {
			users[i].Devices = []db.Device{}
		}
		if onlineMap[users[i].Username] > 0 {
			users[i].Online = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users":           publicUsers(users),
		"public_base_url": strings.TrimRight(s.cfg.Sub.PublicBaseURL, "/"),
	})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username       string  `json:"username"`
		DisplayName    string  `json:"display_name"`
		Note           string  `json:"note"`
		MonthlyQuotaGB float64 `json:"monthly_quota_gb"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !validUsernameRe.MatchString(req.Username) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "用户名需为 2-32 位小写字母、数字、下划线或短横线"})
		return
	}
	if req.MonthlyQuotaGB < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "配额不能为负数"})
		return
	}

	a := audit(r)
	a.Target = req.Username
	var u *db.User
	err := s.changeUsers(r, func(pending *db.Store) error {
		var err error
		u, err = pending.CreateUser(req.Username, req.DisplayName, req.Note, req.MonthlyQuotaGB)
		if err == nil {
			a.Target = fmt.Sprintf("%s (#%d)", u.Username, u.ID)
			a.issued = a.Target + " / 默认设备"
			a.Detail = "已创建默认设备并分配节点凭据"
		}
		return err
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	var req struct {
		DisplayName    *string  `json:"display_name"`
		Note           *string  `json:"note"`
		Enabled        *bool    `json:"enabled"`
		MonthlyQuotaGB *float64 `json:"monthly_quota_gb"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if req.MonthlyQuotaGB != nil && *req.MonthlyQuotaGB < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "配额不能为负数"})
		return
	}
	a := audit(r)
	var changes []string
	if req.Enabled != nil {
		a.Action = "user.disable"
		if *req.Enabled {
			a.Action = "user.enable"
		}
		changes = append(changes, "更新账号状态")
	}
	if req.Note != nil {
		changes = append(changes, "更新备注")
	}
	if req.DisplayName != nil {
		changes = append(changes, "更新显示名")
	}
	if req.MonthlyQuotaGB != nil {
		changes = append(changes, fmt.Sprintf("月配额设为 %g GB", *req.MonthlyQuotaGB))
	}
	if len(changes) == 0 {
		writeJSON(w, 400, map[string]string{"error": "未指定需要更新的字段"})
		return
	}
	a.Detail = strings.Join(changes, "、")
	if err := s.changeUsers(r, func(pending *db.Store) error {
		if err := a.resolve(pending, id, 0); err != nil {
			return err
		}
		return pending.UpdateUser(id, req.DisplayName, req.Note, req.Enabled, req.MonthlyQuotaGB)
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleResetToken(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	var tok string
	a := audit(r)
	err = s.changeMetadata(r, func(p *db.Store) error {
		if err := a.resolve(p, id, 0); err != nil {
			return err
		}
		a.Detail = "重置默认设备订阅链接，节点凭据不变"
		var e error
		tok, e = p.ResetSubToken(id)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]string{"sub_token": tok})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if err := s.changeUsers(r, func(pending *db.Store) error {
		a := audit(r)
		if err := a.resolve(pending, id, 0); err != nil {
			return err
		}
		a.Detail = "已撤销该用户的全部设备和订阅链接"
		return pending.DeleteUser(id)
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "用户删除未完成，请检查用户和线路同步状态"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleClashSub(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	u, err := s.store.GetUserByToken(token)
	if err != nil || u == nil || !u.Enabled {
		http.Error(w, "subscription not found or disabled", http.StatusNotFound)
		return
	}
	yamlOut, err := s.syncer.RenderClashSub(u)
	if err != nil {
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="clash.yaml"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Profile-Update-Interval", "24")
	if _, err := w.Write([]byte(yamlOut)); err == nil && r.Method == http.MethodGet {
		if err := s.store.RecordFetch(u.ID, u.DeviceID, s.guard.ExtractClientIP(r), r.UserAgent(), time.Now()); err != nil {
			log.Printf("record subscription fetch for user %d: %v", u.ID, err)
		}
	}
}

func (s *Server) handleUnbanIP(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	audit(r).Target = ip
	if err := s.changeMetadata(r, func(p *db.Store) error { return p.Unban(ip) }); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) applyUsers(change func(*db.Store) error) error {
	pending, tx, err := s.store.BeginUserChange()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	before, err := pending.Principals()
	if err != nil {
		return err
	}
	if err = change(pending); err != nil {
		return err
	}
	after, err := pending.Principals()
	if err != nil {
		return err
	}
	if sameAccess(before, after) {
		return tx.Commit()
	}
	if !s.cfg.Syncer.Enabled {
		if !s.cfg.Server.DevMode {
			return fmt.Errorf("线路同步未开启，无法变更访问权限")
		}
		return tx.Commit()
	}

	// Refuse to overwrite clients added outside the panel.
	if err = s.syncer.Apply(before, true, nil); err != nil {
		return err
	}
	for i := range after {
		if after[i].Enabled {
			if _, err = s.syncer.RenderClashSub(&after[i]); err != nil {
				return err
			}
		}
	}
	return s.syncer.Apply(after, false, tx.Commit)
}
