package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"vpn-panel/internal/db"
)

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	uid, userErr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	did, deviceErr := strconv.ParseInt(r.PathValue("device"), 10, 64)
	if userErr != nil || deviceErr != nil || uid <= 0 || did <= 0 {
		writeJSON(w, 400, map[string]string{"error": "用户或设备编号无效"})
		return
	}
	a := audit(r)
	err := s.changeUsers(r, func(p *db.Store) error {
		if err := a.resolve(p, uid, did); err != nil {
			return err
		}
		a.Detail = "已删除设备并撤销订阅链接和节点凭据"
		return p.DeleteDevice(uid, did)
	})
	if a.Reason == "not_found" {
		writeJSON(w, 404, map[string]string{"error": "该用户下没有此设备"})
	} else if err != nil {
		writeJSON(w, 409, map[string]string{"error": "设备删除未完成，请检查线路同步状态"})
	} else {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	}
}

func (s *Server) handleDevice(w http.ResponseWriter, r *http.Request) {
	uid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	create := r.Method == http.MethodPost
	var id int64
	if err == nil && !create {
		id, err = strconv.ParseInt(r.PathValue("device"), 10, 64)
	}
	var req struct {
		Label   *string `json:"label"`
		Enabled *bool   `json:"enabled"`
		Renew   bool    `json:"renew"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err != nil || uid <= 0 || (!create && id <= 0) || dec.Decode(&req) != nil ||
		(create && (req.Label == nil || req.Enabled != nil || req.Renew)) ||
		(!create && req.Label == nil && req.Enabled == nil && !req.Renew) {
		writeJSON(w, 400, map[string]string{"error": "设备参数无效"})
		return
	}
	if req.Label != nil {
		name := strings.TrimSpace(*req.Label)
		if name == "" || utf8.RuneCountInString(name) > 48 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			writeJSON(w, 400, map[string]string{"error": "设备名称须为 1 至 48 个可见字符"})
			return
		}
		req.Label = &name
	}
	a := audit(r)
	err = s.changeUsers(r, func(p *db.Store) error {
		if err := a.resolve(p, uid, id); err != nil {
			return err
		}
		if create {
			a.Target += " / " + *req.Label
			a.issued = a.Target
			a.Detail = "已分配独立节点凭据"
			return p.CreateDevice(uid, *req.Label)
		}
		var changes []string
		if req.Label != nil {
			a.Action = "device.rename"
			changes = append(changes, "新名称为 "+*req.Label)
		}
		if req.Enabled != nil {
			a.Action = "device.disable"
			state := "禁用设备"
			if *req.Enabled {
				a.Action = "device.enable"
				state = "启用设备"
			}
			changes = append(changes, state)
		}
		if req.Renew {
			a.Action = "sub.renew"
			changes = append(changes, "已更换该设备的订阅链接和节点凭据，旧配置失效")
		}
		a.Detail = strings.Join(changes, "，")
		return p.UpdateDevice(uid, id, req.Label, req.Enabled, req.Renew)
	})
	if err != nil {
		msg := "设备变更未确认，请检查设备和服务状态"
		if strings.Contains(err.Error(), "devices.user_id, devices.label") {
			msg = "该用户已有同名设备"
		}
		writeJSON(w, 409, map[string]string{"error": msg})
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

// Metadata updates must not interrupt the shared gateways.
func sameAccess(before, after []db.User) bool {
	if len(before) != len(after) {
		return false
	}
	for i, a := range before {
		b := after[i]
		if a.DeviceID != b.DeviceID || a.Enabled != b.Enabled || a.Username != b.Username ||
			a.XrayUUID != b.XrayUUID || a.Hy2Password != b.Hy2Password || !reflect.DeepEqual(a.Routes, b.Routes) {
			return false
		}
	}
	return true
}

// Listing users must not disclose subscription links in the background.
func publicUsers(users []db.User) []db.User {
	for i := range users {
		users[i].SubToken = ""
	}
	return users
}

func (s *Server) handleDeviceLink(w http.ResponseWriter, r *http.Request) {
	uid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	did, e := strconv.ParseInt(r.PathValue("device"), 10, 64)
	if err != nil || e != nil || uid <= 0 || did <= 0 {
		writeJSON(w, 400, map[string]string{"error": "设备参数无效"})
		return
	}
	var token string
	a := audit(r)
	err = s.changeMetadata(r, func(p *db.Store) error {
		if err := a.resolve(p, uid, did); err != nil {
			return err
		}
		var err error
		token, err = p.DeviceToken(uid, did)
		a.Detail = "已获取现有链接，凭据未变更"
		return err
	})
	if err != nil {
		writeJSON(w, 409, map[string]string{"error": "无法获取订阅链接，请检查用户和设备状态"})
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, 200, map[string]string{"sub_token": token})
}
