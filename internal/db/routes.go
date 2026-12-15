package db

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"vpn-panel/internal/config"
)

// Routes holds per-inbound overrides for accounts migrated from separate servers.
type Routes struct {
	profile            config.RoutePair
	UUIDs              map[string]string
	Primary, Secondary HyAccount
	Personal           bool
}
type HyAccount struct{ Name, Password string }

func (r *Routes) Scan(src any) error {
	raw, ok := src.(string)
	if !ok {
		return fmt.Errorf("invalid route data")
	}
	*r = Routes{profile: r.profile}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return err
	}
	pair := r.routePair()
	targets := map[string]any{"UUIDs": &r.UUIDs, "Personal": &r.Personal, pair.Primary.StorageKey: &r.Primary, pair.Secondary.StorageKey: &r.Secondary}
	for k, v := range fields {
		dst, ok := targets[k]
		if !ok {
			return fmt.Errorf("unrecognized route key: check syncer.routes storage_key before using an existing database")
		}
		if err := json.Unmarshal(v, dst); err != nil {
			return err
		}
	}
	return nil
}

func (r Routes) routePair() config.RoutePair {
	if r.profile == (config.RoutePair{}) {
		return config.DefaultRoutes()
	}
	return r.profile
}

func (r Routes) MarshalJSON() ([]byte, error) {
	pair := r.routePair()
	return json.Marshal(map[string]any{"UUIDs": r.UUIDs, "Personal": r.Personal, pair.Primary.StorageKey: r.Primary, pair.Secondary.StorageKey: r.Secondary})
}

func (u User) UUID(tag string) string {
	if id := u.Routes.UUIDs[tag]; id != "" {
		return id
	}
	return u.XrayUUID
}

func (u User) Hy(secondary bool) HyAccount {
	pair := u.Routes.routePair()
	route, suffix := u.Routes.Primary, pair.Primary.AccountSuffix
	if secondary {
		route, suffix = u.Routes.Secondary, pair.Secondary.AccountSuffix
	}
	if route.Name != "" {
		return route
	}
	return HyAccount{u.Username + suffix, u.Hy2Password}
}

type userSQL interface {
	Exec(string, ...any) (sql.Result, error)
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

func (s *Store) userConn() userSQL {
	if s.tx != nil {
		return s.tx
	}
	return s.DB
}

// BeginUserChange keeps pending changes invisible until service checks succeed.
func (s *Store) BeginUserChange() (*Store, *sql.Tx, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, nil, err
	}
	return &Store{DB: s.DB, tx: tx, RouteConfig: s.RouteConfig}, tx, nil
}
