package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"vpn-panel/internal/db"
)

type operationKey struct{}
type operation struct {
	db.AuditEvent
	issued    string
	committed bool
}

func audit(r *http.Request) *operation {
	if a, ok := r.Context().Value(operationKey{}).(*operation); ok {
		return a
	}
	return &operation{}
}

func (s *Server) recordEvent(a db.AuditEvent) {
	if err := s.store.RecordAudit(a); err != nil {
		log.Printf("audit write failed for %s: %v", a.Action, err)
	}
}

func (s *Server) manage(action string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := &operation{AuditEvent: db.AuditEvent{Action: action, Username: "—", ClientIP: s.guard.ExtractClientIP(r), UserAgent: r.UserAgent(), Reason: "invalid_request"}}
		defer func() {
			if !a.committed {
				a.Detail = ""
				s.recordEvent(a.AuditEvent)
			}
		}()
		sess, ok := s.authMgr.GetSession(r)
		if !ok {
			a.Reason = "not_authenticated"
			writeJSON(w, 401, map[string]string{"error": "请先登录"})
			return
		}
		a.Username = sess.Username
		if !requireCSRFHeader(w, r) {
			a.Reason = "missing_header"
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), operationKey{}, a)))
	})
}

func (a *operation) resolve(p *db.Store, uid, did int64) error {
	a.Target = fmt.Sprintf("用户 #%d", uid)
	if did != 0 {
		a.Target += fmt.Sprintf(" / 设备 #%d", did)
	}
	name, err := p.AuditTarget(uid, did)
	if err != nil {
		return err
	}
	a.Target = name
	return nil
}

// Write successful actions with the business change. On rollback only the
// failure is written, after the transaction has released its connection.
func (s *Server) changeUsers(r *http.Request, change func(*db.Store) error) error {
	return auditedChange(r, change, s.applyUsers)
}

func (s *Server) changeMetadata(r *http.Request, change func(*db.Store) error) error {
	return auditedChange(r, change, func(fn func(*db.Store) error) error {
		p, tx, err := s.store.BeginUserChange()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err = fn(p); err != nil {
			return err
		}
		return tx.Commit()
	})
}

func auditedChange(r *http.Request, change func(*db.Store) error, apply func(func(*db.Store) error) error) error {
	a := audit(r)
	a.Reason = "change_failed"
	err := apply(func(p *db.Store) error {
		if err := change(p); err != nil {
			switch {
			case errors.Is(err, sql.ErrNoRows):
				a.Reason = "not_found"
			case strings.Contains(err.Error(), "users.username"):
				a.Reason = "duplicate_user"
			case strings.Contains(err.Error(), "devices.user_id, devices.label"):
				a.Reason = "duplicate_device"
			}
			return err
		}
		entry := a.AuditEvent
		entry.Success = true
		entry.Reason = "ok"
		a.Reason = "audit_failed"
		if err := p.RecordAudit(entry); err != nil {
			return err
		}
		if a.issued != "" {
			entry.Action = "sub.create"
			entry.Target = a.issued
			entry.Detail = "已签发独立订阅链接"
			if err := p.RecordAudit(entry); err != nil {
				return err
			}
		}
		a.Reason = "sync_failed"
		return nil
	})
	a.committed = err == nil
	return err
}

func (s *Server) handleSecurityAudits(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	rows, err := s.store.AuditPage(q.Get("category"), q.Get("status"), strings.TrimSpace(q.Get("q")), before, 51)
	bans, banErr := s.store.ListActiveBans()
	if err != nil || banErr != nil {
		writeJSON(w, 500, map[string]string{"error": "审计记录读取失败"})
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, 200, map[string]any{"audits": rows[:min(len(rows), 50)], "more": len(rows) > 50, "bans": bans})
}
