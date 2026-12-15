package collector

import (
	"testing"
	"vpn-panel/internal/db"
)

func TestMonitorIdentity(t *testing.T) {
	u := db.User{DeviceID: 3, Username: "demo"}
	xr, err := parseXray([]byte(`{"users":[{"email":"demo@vpn","ips":[{"ip":"[2001:db8::1]","lastSeen":"12"},{"ip":"192.0.2.4"}]}]}`), "main", map[string]db.User{"demo": u})
	if err != nil || len(xr) != 2 || xr[0].IP != "2001:db8::1" || xr[1].DeviceID != 3 {
		t.Fatal(xr, err)
	}
	ips := parseHyJournal(`client connected {"id":"demo-primary","addr":"192.0.2.1:500"}
client disconnected {"id":"demo-primary","addr":"192.0.2.1:500"}
client connected {"id":"demo-primary","addr":"192.0.2.2:501"}
client connected {"id":"demo-primary","addr":"192.0.2.2:502"}`)
	for n, expect := range map[int]string{1: "", 2: "192.0.2.2"} {
		rows := hyObservations(map[string]int{"demo-primary": n}, ips, map[string]db.User{"demo-primary": u})
		if len(rows) != 1 || rows[0].IP != expect || rows[0].Peers != n {
			t.Fatal(rows)
		}
	}
	a, b := counters{}, counters{}
	m := Monitor{Rates: map[int64][2]int64{}}
	a.update(nil, m, u, "x", "test", [2]int64{100, 200}, 0)
	b.update(a, m, u, "x", "test", [2]int64{160, 54}, 15)
	if m.Rates[3] != [2]int64{4, 0} {
		t.Fatal(m.Rates)
	}
}
