package auth

import (
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

func TestAntiBruteforceSetupAndProxyExtraction(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.AuthConfig{
		SessionTTL:         time.Hour,
		MaxFailuresPerIP:   3,
		LockoutBaseMinutes: 15,
		RateLimitPerMin:    10,
	}

	mgr := NewManager(cfg, store, true)
	if !mgr.NeedsSetup() {
		t.Fatal("expected fresh DB to need setup")
	}
	if err := mgr.SetupInitialAdmin("wrong-token", "testadmin", "test-passphrase-only"); err == nil {
		t.Fatal("expected wrong setup token to fail")
	}
	if err := mgr.SetupInitialAdmin(mgr.SetupToken(), "testadmin", "test-passphrase-only"); err != nil {
		t.Fatalf("expected valid setup token to succeed: %v", err)
	}
	if mgr.NeedsSetup() {
		t.Fatal("expected NeedsSetup false after setup")
	}
	if !mgr.VerifyCredentials("testadmin", "test-passphrase-only") {
		t.Fatal("expected SQLite admin login to succeed")
	}
	if mgr.VerifyCredentials("testadmin", "wrong") {
		t.Fatal("expected wrong password to fail")
	}

	guard := NewGuard(store, cfg, []string{"127.0.0.1"})

	// Untrusted proxy must NOT allow spoofing X-Forwarded-For
	r1 := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	r1.RemoteAddr = "203.0.113.9:54321"
	r1.Header.Set("X-Forwarded-For", "192.0.2.44")
	if got := guard.ExtractClientIP(r1); got != "203.0.113.9" {
		t.Fatalf("expected 203.0.113.9, got %s", got)
	}

	// Trusted proxy walks XFF right-to-left (ignoring client-prepended spoofed IP)
	r2 := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	r2.RemoteAddr = "127.0.0.1:12345"
	r2.Header.Set("X-Forwarded-For", "192.0.2.45, 198.51.100.7, 127.0.0.1")
	if got := guard.ExtractClientIP(r2); got != "198.51.100.7" {
		t.Fatalf("expected 198.51.100.7, got %s", got)
	}

	// IPv6 /64 bucketing prevents host-bit rotation bypass
	if BucketKey("2001:db8:abcd:1234::1") != BucketKey("2001:db8:abcd:1234::9999") {
		t.Fatal("expected same /64 bucket for IPv6 addresses in same subnet")
	}

	// Progressive lockout after 3 atomic failures
	ip := "198.51.100.7"
	for i := 0; i < 3; i++ {
		guard.RecordFailure(ip, "testadmin", "curl", "invalid_credentials")
	}
	ok, retry, _ := guard.CheckAllowed(ip)
	if ok || retry <= 0 {
		t.Fatalf("expected IP to be banned after 3 failures, got ok=%v retry=%v", ok, retry)
	}

	guard.RecordSuccess(ip, "testadmin", "curl")
	if ok, _, _ := guard.CheckAllowed(ip); !ok {
		t.Fatal("expected IP to be allowed after clear")
	}
}
