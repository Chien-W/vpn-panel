package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

const (
	SessionCookieName = "vpn_panel_sid"
	bcryptCost        = 12
)

// dummyHash uses the exact same bcrypt cost as real hashes to prevent timing enumeration.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy-timing-equalizer-password"), bcryptCost)

type Session struct {
	ID        string
	Username  string
	ClientIP  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type Manager struct {
	cfg        config.AuthConfig
	store      *db.Store
	secure     bool
	setupToken string
	bcryptSem  chan struct{} // bounds concurrent bcrypt ops on 1C1G VPS

	mu       sync.RWMutex
	sessions map[string]Session
}

func NewManager(cfg config.AuthConfig, store *db.Store, secureCookie bool) *Manager {
	m := &Manager{
		cfg:        cfg,
		store:      store,
		secure:     secureCookie,
		setupToken: db.RandomHex(16),
		bcryptSem:  make(chan struct{}, 2),
		sessions:   make(map[string]Session),
	}
	go m.gcLoop()
	return m
}

func (m *Manager) SetupToken() string {
	return m.setupToken
}

func HashPassword(plain string) (string, error) {
	if len(plain) < 8 {
		return "", errors.New("密码长度至少为 8 位")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// NeedsSetup returns true when neither SQLite admins table nor config.yaml has an admin configured.
// Fails closed (returns false) on DB error so a broken DB cannot open setup to attackers.
func (m *Manager) NeedsSetup() bool {
	if m.store != nil {
		has, err := m.store.HasAnyAdmin()
		if err != nil {
			return false
		}
		if has {
			return false
		}
	}
	return m.cfg.AdminPasswordHash == ""
}

func (m *Manager) SetupInitialAdmin(token, username, password string) error {
	if !m.NeedsSetup() {
		return errors.New("管理员已初始化，无法重复设置")
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(m.setupToken)) != 1 {
		return errors.New("初始化授权码无效")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	return m.store.CreateInitialAdmin(username, hash)
}

func (m *Manager) VerifyCredentials(username, password string) bool {
	return m.CredentialResult(username, password) == "ok"
}

// CredentialResult is for protected audit logs only. The public login
// response intentionally does not distinguish account and password failures.
func (m *Manager) CredentialResult(username, password string) string {
	m.bcryptSem <- struct{}{}
	defer func() { <-m.bcryptSem }()
	hash := m.cfg.AdminPasswordHash
	found := subtle.ConstantTimeCompare([]byte(username), []byte(m.cfg.AdminUsername)) == 1
	if m.store != nil {
		has, err := m.store.HasAnyAdmin()
		if err != nil {
			return "auth_unavailable"
		}
		if has {
			adm, err := m.store.GetAdminByUsername(username)
			if err != nil {
				return "auth_unavailable"
			}
			found = adm != nil
			if found {
				hash = adm.PasswordHash
			}
		} else if hash == "" {
			return "setup_required"
		}
	}
	if !found {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return "unknown_admin"
	}
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, bcrypt.ErrMismatchedHashAndPassword), errors.Is(err, bcrypt.ErrPasswordTooLong):
		return "wrong_password"
	default:
		return "auth_unavailable"
	}
}

func (m *Manager) CreateSession(username, clientIP string) Session {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	now := time.Now()
	sess := Session{
		ID:        hex.EncodeToString(b),
		Username:  username,
		ClientIP:  clientIP,
		CreatedAt: now,
		ExpiresAt: now.Add(m.cfg.SessionTTL),
	}
	m.mu.Lock()
	m.sessions[sess.ID] = sess
	m.mu.Unlock()
	return sess
}

func (m *Manager) GetSession(r *http.Request) (Session, bool) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || c.Value == "" {
		return Session{}, false
	}
	m.mu.RLock()
	sess, ok := m.sessions[c.Value]
	m.mu.RUnlock()
	if !ok || time.Now().After(sess.ExpiresAt) {
		if ok {
			m.DeleteSession(c.Value)
		}
		return Session{}, false
	}
	return sess, true
}

func (m *Manager) DeleteSession(sid string) {
	m.mu.Lock()
	delete(m.sessions, sid)
	m.mu.Unlock()
}

func (m *Manager) SetSessionCookie(w http.ResponseWriter, sess Session) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(time.Until(sess.ExpiresAt).Seconds()),
	})
}

func (m *Manager) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (m *Manager) gcLoop() {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		m.mu.Lock()
		for id, s := range m.sessions {
			if now.After(s.ExpiresAt) {
				delete(m.sessions, id)
			}
		}
		m.mu.Unlock()
	}
}
