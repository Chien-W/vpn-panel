package db

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSourceRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retention.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, err := s.CreateUser("demo", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	cutoff := now.Add(-90 * 24 * time.Hour)
	old := cutoff.Add(-time.Second)
	// Include the original Go driver format and a non-subscription row.
	legacy := old.In(time.FixedZone("CST", 8*3600)).String() + " m=+123.456"
	for _, protocol := range []string{"sub-fetch", "unrelated"} {
		if _, err = s.DB.Exec("INSERT INTO user_ip_activity VALUES(?,?,'',?,'legacy',?,1)", u.ID, "192.0.2.1", protocol, legacy); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.migrate(); err != nil {
		t.Fatal(err)
	}
	record := func(ua string, at time.Time) {
		t.Helper()
		if err := s.RecordFetch(u.ID, 1, "192.0.2.2", ua, at); err != nil {
			t.Fatal(err)
		}
	}
	record("old", old)
	record("boundary", cutoff)
	record("fresh", old)
	record("fresh", now)
	if sources, err := s.ListSubscriptionSources(); err != nil || len(sources) != 1 || sources[0].FetchCount != 2 {
		t.Fatal("expiry before periodic cleanup", sources, err)
	}
	if err := s.pruneSubscriptionSources(now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for query, want := range map[string]int{
		"SELECT count(*) FROM user_ip_activity WHERE protocol='unrelated'":              1,
		"SELECT count(*) FROM user_ip_activity WHERE protocol='sub-fetch'":              0,
		"SELECT count(*) FROM subscription_clients":                                     0,
		"SELECT count(*) FROM device_fetches":                                           2,
		"SELECT count(*) FROM device_fetches WHERE client_ua='boundary'":                1,
		"SELECT count(*) FROM device_fetches WHERE client_ua='fresh' AND fetch_count=2": 1,
	} {
		var n int
		if err := reopened.DB.QueryRow(query).Scan(&n); err != nil || n != want {
			t.Fatalf("%s: got %d want %d (%v)", query, n, want, err)
		}
	}
}
