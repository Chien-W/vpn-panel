package db

import (
	"database/sql"
	"fmt"
	"regexp"
	"strings"
)

func (s *Store) migrateAudits() error {
	for _, col := range []struct{ name, def string }{{"action", "auth.login"}, {"target", ""}, {"detail", ""}} {
		var present bool
		if err := s.DB.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('login_audits') WHERE name=?)", col.name).Scan(&present); err != nil {
			return err
		}
		if !present {
			if _, err := s.DB.Exec("ALTER TABLE login_audits ADD COLUMN " + col.name + " TEXT NOT NULL DEFAULT '" + col.def + "'"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) RecordLoginAudit(ip, username string, success bool, reason, ua string) error {
	return s.RecordAudit(AuditEvent{Action: "auth.login", Username: username, ClientIP: ip, Success: success, Reason: reason, UserAgent: ua})
}

var auditSecret = regexp.MustCompile("(?i)https?://[^[:space:]]+|[a-f0-9]{32,}|[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}")

func auditText(s string, limit int) string {
	s = auditSecret.ReplaceAllString(s, "[已隐藏]")
	chars := []rune(strings.Join(strings.Fields(s), " "))
	return string(chars[:min(limit, len(chars))])
}

func (s *Store) RecordAudit(a AuditEvent) error {
	_, err := s.userConn().Exec(`INSERT INTO login_audits(client_ip,username,success,reason,user_agent,action,target,detail)
 VALUES(?,?,?,?,?,?,?,?)`, a.ClientIP, auditText(a.Username, 64), a.Success, a.Reason, auditText(a.UserAgent, 256), a.Action, auditText(a.Target, 180), auditText(a.Detail, 300))
	return err
}

// Resolve the target before a rename or deletion, in the same transaction.
func (s *Store) AuditTarget(uid, did int64) (string, error) {
	var name, label string
	if did == 0 {
		err := s.userConn().QueryRow("SELECT username FROM users WHERE id=?", uid).Scan(&name)
		return fmt.Sprintf("%s (#%d)", name, uid), err
	}
	err := s.userConn().QueryRow(`SELECT u.username,d.label FROM devices d JOIN users u ON u.id=d.user_id
 WHERE u.id=? AND d.id=?`, uid, did).Scan(&name, &label)
	return fmt.Sprintf("%s / %s (#%d)", name, label, did), err
}

func (s *Store) AuditPage(category, status, keyword string, before int64, limit int) ([]AuditEvent, error) {
	rows, err := s.DB.Query(`SELECT id,created_at,client_ip,username,success,reason,user_agent,action,target,detail
 FROM login_audits WHERE (?1=0 OR id<?1)
 AND (?2='' OR substr(action,1,instr(action,'.')-1)=?2)
 AND (?3='' OR cast(success AS TEXT)=?3)
 AND (?4='' OR instr(lower(username||' '||target||' '||client_ip),lower(?4))>0)
 ORDER BY id DESC LIMIT ?5`, before, category, status, keyword, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []AuditEvent{}
	for rows.Next() {
		var a AuditEvent
		if err = rows.Scan(&a.ID, &a.CreatedAt, &a.ClientIP, &a.Username, &a.Success, &a.Reason, &a.UserAgent, &a.Action, &a.Target, &a.Detail); err != nil {
			return nil, err
		}
		a.UserAgent = auditText(a.UserAgent, 256)
		a.Username = auditText(a.Username, 64)
		list = append(list, a)
	}
	return list, rows.Err()
}

func (s *Store) Unban(ip string) error {
	res, err := s.userConn().Exec("DELETE FROM ip_bans WHERE client_ip=? AND banned_until>CURRENT_TIMESTAMP", ip)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}
