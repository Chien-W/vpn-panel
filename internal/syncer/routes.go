package syncer

import (
	"encoding/json"
	"fmt"
	"gopkg.in/yaml.v3"
	"reflect"
	"strings"
	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

func equivalent(a, b []byte, isJSON bool) bool {
	var before, after any
	if isJSON {
		return json.Unmarshal(a, &before) == nil && json.Unmarshal(b, &after) == nil && reflect.DeepEqual(before, after)
	}
	return yaml.Unmarshal(a, &before) == nil && yaml.Unmarshal(b, &after) == nil && reflect.DeepEqual(before, after)
}

func configureHy(doc map[string]any, users []db.User, pair config.RoutePair) error {
	if pair == (config.RoutePair{}) {
		pair = config.DefaultRoutes()
	}
	auth, _ := doc["auth"].(map[string]any)
	if auth["type"] != "userpass" {
		return fmt.Errorf("unsupported Hysteria authentication")
	}
	passwords := map[string]string{}
	var rules []any
	for _, secondary := range []bool{true, false} {
		outbound := pair.Primary.Outbound
		if secondary {
			outbound = pair.Secondary.Outbound
		}
		for _, u := range users {
			account := u.Hy(secondary)
			if account.Name == "" || account.Password == "" || passwords[account.Name] != "" {
				return fmt.Errorf("invalid or duplicate Hysteria account")
			}
			passwords[account.Name] = account.Password
			rules = append(rules, map[string]any{"outbound": outbound, "match": fmt.Sprintf("auth.id == %q", account.Name)})
		}
	}

	if len(passwords) == 0 {
		// userpass requires a nonempty map. No issued credentials survive.
		passwords["panel-disabled"] = db.RandomHex(32)
		if old, ok := auth["userpass"].(map[string]any); ok && len(old) == 1 {
			if pw, ok := old["panel-disabled"].(string); ok && len(pw) == 64 {
				passwords["panel-disabled"] = pw
			}
		}
	}
	auth["userpass"] = passwords
	acl, ok := doc["acl"].(map[string]any)
	if !ok {
		if doc["outbounds"] != nil {
			return fmt.Errorf("missing route ACL")
		}
		return nil
	}
	old, ok := acl["rules"].([]any)
	if !ok || len(old) == 0 {
		return fmt.Errorf("unsupported Hysteria ACL")
	}
	for i, entry := range old {
		r, _ := entry.(map[string]any)
		if i == len(old)-1 && r["outbound"] == "reject" && len(r) == 1 {
			acl["rules"] = append(rules, entry)
			return nil
		}
		expr, _ := r["match"].(string)
		if len(r) != 2 || (r["outbound"] != pair.Secondary.Outbound && r["outbound"] != pair.Primary.Outbound) || !strings.HasPrefix(expr, "auth.id == ") {
			return fmt.Errorf("unmanaged Hysteria ACL rule")
		}
	}
	return fmt.Errorf("missing final reject rule")
}
