package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"
	"vpn-panel/internal/db"
)

type member struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Flow  string `json:"flow,omitempty"`
	Level int    `json:"level"`
}

type roster map[string]member
type inbound struct {
	Tag      string
	Settings struct{ Clients []member }
}
type xrayDoc struct {
	API struct {
		Listen   string
		Services []string
	}
	Inbounds []inbound
}
type change struct {
	bin, addr, tag string
	before, after  roster
}

func local(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr().IsLoopback() && ap.Port() != 0
}

func (doc *xrayDoc) roster(tag string) (roster, error) {
	result := roster{}
	for _, in := range doc.Inbounds {
		if in.Tag != tag {
			continue
		}
		for _, m := range in.Settings.Clients {
			if m.Email == "" || m.ID == "" || result[m.Email].ID != "" {
				return nil, errors.New("invalid or duplicate Xray user")
			}
			result[m.Email] = m
		}
		return result, nil
	}
	return nil, errors.New("missing Xray inbound")
}

func (s *Syncer) plan(f *stagedFile) ([]change, error) {
	raw, err := os.ReadFile(f.tmpPath)
	if err != nil {
		return nil, err
	}
	var old, next xrayDoc
	if json.Unmarshal(f.origRaw, &old) != nil || json.Unmarshal(raw, &next) != nil {
		return nil, errors.New("invalid Xray configuration")
	}
	if !local(old.API.Listen) || !slices.Contains(old.API.Services, "HandlerService") {
		return nil, errors.New("Xray 未启用本机动态用户管理，已取消操作")
	}
	var changes []change
	for _, tag := range f.tags {
		before, e := old.roster(tag)
		if e != nil {
			return nil, e
		}
		after, e := next.roster(tag)
		if e != nil {
			return nil, e
		}
		if maps.Equal(before, after) {
			continue
		}
		c := change{s.xrayBin, old.API.Listen, tag, before, after}
		if e = c.verify(before); e != nil {
			return nil, e
		}
		changes = append(changes, c)
	}
	return changes, nil
}

func (c change) call(op string, input []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, append([]string{"api", op, "-s", c.addr}, args...)...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("Xray %s failed: %w", op, err)
	}
	return out, nil
}

func (c change) current() (roster, error) {
	raw, err := c.call("inbounduser", nil, "-tag="+c.tag)
	if err != nil {
		return nil, err
	}
	var data struct {
		Users []struct {
			Email   string
			Level   int
			Account struct{ ID, Flow string }
		}
	}
	if json.Unmarshal(raw, &data) != nil || (data.Users == nil && string(bytes.TrimSpace(raw)) != "{}") {
		return nil, errors.New("invalid Xray user response")
	}
	now := roster{}
	for _, u := range data.Users {
		if u.Email == "" || u.Account.ID == "" || now[u.Email].ID != "" {
			return nil, errors.New("invalid Xray account")
		}
		now[u.Email] = member{u.Account.ID, u.Email, u.Account.Flow, u.Level}
	}
	return now, nil
}

func (c change) verify(want roster) error {
	now, err := c.current()
	if err != nil {
		return err
	}
	if !maps.Equal(now, want) {
		return errors.New("Xray 运行中的用户与预期不一致")
	}
	return nil
}

// Restore only the identities touched by this operation, even after a partial CLI failure.
func (c change) reconcile(undo bool) error {
	from, to := c.before, c.after
	if undo {
		from, to = to, from
	}
	live, err := c.current()
	if err != nil {
		return err
	}
	if !undo && !maps.Equal(live, from) {
		return errors.New("concurrent Xray user change")
	}
	var remove []string
	var add []member
	for id, m := range from {
		if m == to[id] || live[id] == to[id] || live[id].ID == "" {
			continue
		}
		if live[id] != m {
			return errors.New("unexpected replacement Xray user")
		}
		remove = append(remove, id)
	}
	for id, m := range to {
		if m == from[id] || live[id] == m {
			continue
		}
		if live[id].ID != "" && live[id] != from[id] {
			return errors.New("unexpected Xray credential")
		}
		add = append(add, m)
	}
	if len(remove) > 0 {
		if _, err = c.call("rmu", nil, append([]string{"-tag=" + c.tag}, remove...)...); err != nil {
			return err
		}
	}
	if len(add) > 0 {
		// adu parses an inbound, but only registers clients on the existing tag.
		entry := map[string]any{"tag": c.tag, "port": 1, "protocol": "vless", "settings": map[string]any{"clients": add, "decryption": "none"}}
		raw, e := json.Marshal(map[string]any{"inbounds": []any{entry}})
		if e != nil {
			return e
		}
		if _, err = c.call("adu", raw, "/dev/stdin"); err != nil {
			return err
		}
	}
	return c.verify(to)
}

func restore(f *stagedFile) error {
	raw, err := os.ReadFile(f.cfgPath)
	if err != nil || !bytes.Equal(raw, f.installed) {
		return errors.New("refusing to overwrite concurrent Xray changes")
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.cfgPath), ".panel-restore-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(f.origRaw)
	if err = errors.Join(werr, tmp.Chmod(f.origPerm), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.cfgPath)
}

func (s *Syncer) publish(staged []*stagedFile, users []db.User, commit func() error) (err error) {
	var ops []change
	for _, f := range staged {
		list, e := s.plan(f)
		if e != nil {
			return e
		}
		if len(list) > 0 {
			f.installed, e = os.ReadFile(f.tmpPath)
			if e != nil {
				return e
			}
			ops = append(ops, list...)
		}
	}
	var files []*stagedFile
	var attempted []change
	var finish func(bool)
	defer func() {
		if err != nil {
			for _, f := range files {
				err = errors.Join(err, restore(f))
			}
			for i := len(attempted) - 1; i >= 0; i-- {
				if e := attempted[i].reconcile(true); e != nil {
					err = errors.Join(err, fmt.Errorf("Xray rollback: %w", e))
				}
			}
		}
		if finish != nil {
			finish(err == nil)
		}
	}()
	for _, f := range staged {
		if f.installed == nil {
			continue
		}
		if curr, e := os.ReadFile(f.cfgPath); e != nil || !bytes.Equal(curr, f.origRaw) {
			return errors.New("concurrent Xray configuration change")
		}
		if err = os.Rename(f.tmpPath, f.cfgPath); err != nil {
			return err
		}
		f.tmpPath = ""
		files = append(files, f)
	}
	for _, c := range ops {
		attempted = append(attempted, c)
		if err = c.reconcile(false); err != nil {
			return err
		}
	}
	if s.cfg.HysteriaConfig != "" {
		if s.hy == nil {
			return errors.New("Hysteria2 动态认证未启动")
		}
		finish, err = s.hy.prepare(users)
		if err != nil {
			return err
		}
	}
	return commit()
}
