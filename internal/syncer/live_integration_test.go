package syncer

import (
	"errors"
	"fmt"
	"github.com/google/uuid"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

// Only run with test binaries inside an isolated network namespace.
func TestLiveServices(t *testing.T) {
	if os.Getenv("PANEL_ISOLATED_TEST") != "1" {
		t.Skip("isolated services only")
	}
	t.Chdir(t.TempDir())
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, data string) { must(os.WriteFile(path, []byte(data), 0600)) }
	run := func(bin string, args ...string) {
		cmd := exec.Command(bin, args...)
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		must(cmd.Start())
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	}
	ln, e := net.Listen("tcp", "127.0.0.1:18888")
	must(e)
	defer ln.Close()
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				// The local echo endpoint also acts as a SOCKS test double for Xray.
				buf := make([]byte, 260)
				if _, e := io.ReadFull(c, buf[:2]); e != nil {
					return
				}
				if buf[0] == 5 {
					if _, e := io.ReadFull(c, buf[:int(buf[1])]); e != nil {
						return
					}
					c.Write([]byte{5, 0})
					if _, e := io.ReadFull(c, buf[:10]); e != nil || buf[3] != 1 {
						return
					}
					buf[1] = 0
					c.Write(buf[:10])
				} else {
					c.Write(buf[:2])
				}
				io.Copy(c, c)
			}()
		}
	}()
	xray := "/check/xray"
	hy := "/check/hysteria"
	must(exec.Command(hy, "cert", "--host", "127.0.0.1").Run())
	a := db.User{Enabled: true, Username: db.RandomHex(6), XrayUUID: uuid.NewString(), Hy2Password: db.RandomHex(24)}
	b := db.User{Enabled: true, Username: db.RandomHex(6), XrayUUID: uuid.NewString(), Hy2Password: db.RandomHex(24)}
	both := []db.User{a, b}
	sc := config.SyncerConfig{Enabled: true, XrayMainConfig: "x.json", XrayMainInboundTags: []string{"test"}, HysteriaConfig: "hy.yaml", HysteriaAuthListen: "127.0.0.1:18880"}
	cc := config.CollectorConfig{HysteriaAPIURL: "http://127.0.0.1:18881", HysteriaSecret: db.RandomHex(12)}
	sc.XraySecondaryConfig = "x2.json"
	sc.XraySecondaryInboundTags = []string{"test"}
	sy := New(sc, config.SubConfig{}, xray, false)
	write("x.json", fmt.Sprintf(`{"api":{"tag":"api","listen":"127.0.0.1:18882","services":["HandlerService"]},"inbounds":[{"tag":"test","listen":"127.0.0.1","port":18883,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"%s","email":"%s","level":0},{"id":"%s","email":"%s","level":0}]}}],"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":18888}]}}]}`, a.XrayUUID, a.Username+"@vpn", b.XrayUUID, b.Username+"@vpn"))
	write("hy.yaml", fmt.Sprintf(`listen: 127.0.0.1:18884
tls: {cert: server.crt, key: server.key}
auth:
  type: http
  http: {url: http://127.0.0.1:18880/auth}
trafficStats:
  listen: 127.0.0.1:18881
  secret: %s
outbounds:
  - {name: primary, type: direct}
  - {name: secondary, type: direct}
acl:
  rules:
    - {outbound: primary, match: 'auth.id startsWith "p/"'}
    - {outbound: secondary, match: 'auth.id startsWith "s/"'}
    - {outbound: reject}
`, cc.HysteriaSecret))
	server, e := sy.StartAuth(cc, both)
	must(e)
	defer server.Close()
	raw, e := os.ReadFile("x.json")
	must(e)
	write("x2.json", strings.NewReplacer("18882", "18885", "18883", "18886").Replace(string(raw)))
	run(xray, "run", "-c", "x2.json")
	run(xray, "run", "-c", "x.json")
	run(hy, "server", "-c", "hy.yaml", "--disable-update-check")
	time.Sleep(time.Second)
	for i, u := range both {
		file := fmt.Sprintf("client%d.json", i)
		write(file, fmt.Sprintf(`{"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":18888,"network":"tcp"}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":18883,"users":[{"id":"%s","encryption":"none"}]}]}}]}`, 18900+i, u.XrayUUID))
		run(xray, "run", "-c", file)
		file = fmt.Sprintf("client%d.yaml", i)
		key := u.Hy(i == 1)
		write(file, fmt.Sprintf(`server: 127.0.0.1:18884
auth: "%s:%s"
tls: {ca: server.crt, sni: 127.0.0.1}
tcpForwarding:
 - listen: 127.0.0.1:%d
   remote: 127.0.0.1:18888
`, key.Name, key.Password, 18902+i))
		run(hy, "client", "-c", file, "--disable-update-check")
	}
	time.Sleep(time.Second)
	dial := func(port int) net.Conn {
		c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		must(e)
		t.Cleanup(func() { c.Close() })
		return c
	}
	ping := func(c net.Conn) bool {
		c.SetDeadline(time.Now().Add(time.Second))
		if _, e := c.Write([]byte("ok")); e != nil {
			return false
		}
		v := make([]byte, 2)
		_, e := io.ReadFull(c, v)
		return e == nil && string(v) == "ok"
	}
	xa, xb, ha, hb := dial(18900), dial(18901), dial(18902), dial(18903)
	for i, c := range []net.Conn{xa, xb, ha, hb} {
		if !ping(c) {
			t.Fatalf("baseline %d", i)
		}
	}
	must(sy.Apply(both, true, nil))
	after := []db.User{b}
	commit := func() error { return nil }
	// A kick error must compensate both Xray instances without restarting either.
	sy.hy.statsKey = db.RandomHex(16)
	if e := sy.Apply(after, false, commit); e == nil {
		t.Fatal("invalid kick authorization was accepted")
	}
	sy.hy.statsKey = cc.HysteriaSecret
	must(sy.Apply(both, true, nil))
	if !ping(xb) || !ping(hb) || !ping(dial(18900)) {
		t.Fatal("failed kick rollback")
	}
	must(sy.Apply(after, false, commit))
	time.Sleep(500 * time.Millisecond)
	t.Log("Xray existing stream still active after credential removal:", ping(xa))
	if ping(ha) {
		t.Fatal("revoked Hysteria2 session survived kick")
	}
	if !ping(xb) || !ping(hb) {
		t.Fatal("unrelated client interrupted")
	}
	if ping(dial(18900)) || ping(dial(18902)) {
		t.Fatal("revoked user reconnected")
	}
	if err := sy.Apply(both, false, func() error { return os.ErrPermission }); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	must(sy.Apply(after, true, nil))
	if !ping(xb) || !ping(hb) || ping(dial(18900)) {
		t.Fatal("failed rollback isolation")
	}
	must(sy.Apply(both, false, commit))
	must(sy.Apply(both, true, nil))
	if !ping(xb) || !ping(hb) || !ping(dial(18900)) || !ping(dial(18902)) {
		t.Fatal("restore")
	}

	rotated := a
	rotated.XrayUUID = uuid.NewString()
	rotated.Hy2Password = db.RandomHex(24)
	both[0] = rotated
	must(sy.Apply(both, false, commit))
	must(sy.Apply(both, true, nil))
	if !ping(xb) || !ping(hb) || ping(dial(18900)) || ping(dial(18902)) {
		t.Fatal("rotation isolation")
	}
}
