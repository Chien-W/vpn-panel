package syncer

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"vpn-panel/internal/db"
)

func TestHyLiveAuth(t *testing.T) {
	a := db.User{Enabled: true, Username: db.RandomHex(6), Hy2Password: db.RandomHex(24)}
	b := db.User{Enabled: false, Username: db.RandomHex(6), Hy2Password: db.RandomHex(24)}
	h := &hyLive{}
	users := []db.User{a, b}
	initial, err := credentials(users)
	if err != nil {
		t.Fatal(err)
	}
	h.current.Store(&initial)
	request := func(name, key, want string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"auth": name + ":" + key})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/auth", bytes.NewReader(body)))
		var reply struct {
			OK bool
			ID string
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.OK != (want != "") || reply.ID != want || bytes.Contains(w.Body.Bytes(), []byte(key)) {
			t.Fatal("unexpected authentication result")
		}
	}
	request(a.Hy(false).Name, a.Hy2Password, "p/"+a.Hy(false).Name)
	request(a.Hy(true).Name, a.Hy2Password, "s/"+a.Hy(true).Name)
	request(a.Hy(false).Name, b.Hy2Password, "")
	request(b.Hy(false).Name, b.Hy2Password, "")
	request(a.Hy(false).Name, a.Hy2Password+":extra", "")
	if _, err := credentials([]db.User{a, a}); err == nil {
		t.Fatal("duplicate credential")
	}
	if local("0.0.0.0:8080") || local("localhost:0") || local("192.0.2.1:8080") || !local("[::1]:8080") {
		t.Fatal("loopback validation")
	}
	if _, err := h.prepare(nil); err == nil {
		t.Fatal("missing kick API")
	}
	request(a.Hy(false).Name, a.Hy2Password, "p/"+a.Hy(false).Name)
}
