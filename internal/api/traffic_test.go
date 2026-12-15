package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"vpn-panel/internal/db"
)

func TestTrafficCalendar(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "ranges.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s := &Server{store: store}
	u, err := store.CreateUser("a1", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 2, 14, 25, 30, 0, time.FixedZone("CST", 8*3600))
	midnight := time.Date(2027, 1, 1, 0, 0, 0, 0, now.Location())
	for _, offset := range []int{-2, -1, 0, 1, 2, 1440} {
		instant := midnight.Add(time.Duration(offset)*time.Minute + 40*time.Second)
		for _, id := range []int64{u.ID, 0} {
			if err = store.RecordTraffic(instant, id, "source", "in", 1, 10); err != nil {
				t.Fatal(err)
			}
		}
	}
	type result struct {
		Points []db.TrafficPoint
		Unit   string
	}
	query := func(q string, want int) result {
		t.Helper()
		w := httptest.NewRecorder()
		s.trafficRange(w, httptest.NewRequest("GET", "/api/v1/traffic?"+q, nil), now)
		if w.Code != want {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body.String())
		}
		var r result
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, tc := range []struct {
		q, unit string
		n       int
		total   int64
	}{
		{"", "hour", 15, 1},
		{"days=7", "day", 7, 6}, {"days=30", "day", 30, 6}, {"days=1", "hour", 15, 1},
		{"day=2027-01-01", "hour", 24, 3}, {"day=2026-12-31", "hour", 24, 2},
		{"start=2026-12-31T23:59&end=2027-01-01T00:01", "day", 2, 3},
		{"start=2027-01-01T00:01&end=2027-01-01T00:01", "hour", 1, 1},
		{"days=7&user_id=1234", "day", 7, 0},
	} {
		r := query(tc.q, 200)
		var up, down int64
		for _, p := range r.Points {
			up += p.UplinkBytes
			down += p.DownlinkBytes
		}
		if r.Unit != tc.unit || len(r.Points) != tc.n || up != tc.total || down != tc.total*10 {
			t.Errorf("%s: %+v", tc.q, r)
		}
	}
	if query("days=7", 200).Points[4].Date != "2026-12-31" {
		t.Fatal("missing full date")
	}
	for _, q := range []string{"start=2027-01-01T00:01&end=2027-01-01T00:00", "day=2027-01-03", "start=bad", "day=2026-02-30", "days=-1"} {
		query(q, 400)
	}
}

func TestDeviceUsage(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "devices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s := &Server{store: store}
	if _, err = store.CreateUser("owner", "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err = store.CreateDevice(1, "tablet"); err != nil {
		t.Fatal(err)
	}
	if _, err = store.CreateUser("other", "", "", 0); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 5, 0, 0, time.Local)
	for i, n := range []int64{10, 20, 100} {
		uid := int64(1)
		if i == 2 {
			uid = 2
		}
		if err = store.RecordDeviceTraffic(now, uid, int64(i+1), "x", string(rune('a'+i)), "x", n, n*10); err != nil {
			t.Fatal(err)
		}
	}
	if err = store.RecordDeviceTraffic(now.Add(-time.Hour), 1, 2, "hy", "d", "hy", 3, 30); err != nil {
		t.Fatal(err)
	}
	if _, err = store.DB.Exec("INSERT INTO device_unallocated VALUES(2,'2026-12-15',4,40); INSERT INTO device_daily VALUES(2,'2026-12-15','legacy',4,40)"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		q       string
		up, old int64
		partial bool
	}{
		{"user_id=1&days=1", 33, 0, false},
		{"user_id=2&days=7", 100, 0, false},
		{"user_id=1&device_id=2&days=30", 27, 0, false},
		{"device_id=2&day=2026-12-15", 23, 4, false},
		{"device_id=2&start=2026-12-15T12:05&end=2026-12-15T12:05", 20, 4, true},
		{"device_id=2&start=2026-12-14T00:00&end=2026-12-15T11:05", 3, 4, true},
	} {
		w := httptest.NewRecorder()
		s.trafficRange(w, httptest.NewRequest("GET", "/api/v1/traffic?"+tc.q, nil), now)
		var res struct {
			Points      []db.TrafficPoint
			Unallocated db.TrafficPoint
			Partial     bool
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatal(tc.q, w.Body)
		}
		var sum int64
		for _, p := range res.Points {
			sum += p.UplinkBytes
		}
		if sum != tc.up || res.Unallocated.UplinkBytes != tc.old || res.Partial != tc.partial {
			t.Fatal(tc.q, sum, res.Unallocated, res.Partial)
		}
	}
	for _, q := range []string{"device_id=0", "device_id=2&user_id=2", "device_id=notanid", "device_id=99"} {
		w := httptest.NewRecorder()
		s.trafficRange(w, httptest.NewRequest("GET", "/api/v1/traffic?"+q, nil), now)
		if w.Code != 400 {
			t.Fatal(q, w.Code)
		}
	}
	totals, err := store.UserTotals(now)
	if err != nil || len(totals) != 2 || totals[0].Today[0] != 33 || totals[1].Total[1] != 1000 {
		t.Fatal(totals, err)
	}
}
