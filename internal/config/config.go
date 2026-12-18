package config

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Database  DatabaseConfig  `yaml:"database"`
	Auth      AuthConfig      `yaml:"auth"`
	Collector CollectorConfig `yaml:"collector"`
	Syncer    SyncerConfig    `yaml:"syncer"`
	Sub       SubConfig       `yaml:"subscription"`
}

type ServerConfig struct {
	ListenAddr     string   `yaml:"listen_addr"`     // e.g. "127.0.0.1:18080"
	TrustedProxies []string `yaml:"trusted_proxies"` // e.g. ["127.0.0.1", "::1"]
	SecureCookie   bool     `yaml:"secure_cookie"`   // true when behind HTTPS Nginx
	DevMode        bool     `yaml:"dev_mode"`        // true for local macOS dev (mock collector/syncer)
}

type DatabaseConfig struct {
	Path string `yaml:"path"` // e.g. "/var/lib/vpn-panel/panel.db"
}

type AuthConfig struct {
	AdminUsername      string        `yaml:"admin_username"`
	AdminPasswordHash  string        `yaml:"admin_password_hash"` // bcrypt hash
	SessionTTL         time.Duration `yaml:"session_ttl"`
	MaxFailuresPerIP   int           `yaml:"max_failures_per_ip"`  // default 5
	LockoutBaseMinutes int           `yaml:"lockout_base_minutes"` // default 15 (15m -> 60m -> 24h)
	RateLimitPerMin    int           `yaml:"rate_limit_per_min"`   // default 10 login attempts/min/IP
}

type CollectorConfig struct {
	IntervalSeconds int           `yaml:"interval_seconds"` // default 300 (5 min)
	XrayBin         string        `yaml:"xray_bin"`         // "/usr/local/bin/xray"
	XrayAPIs        []XrayAPIItem `yaml:"xray_apis"`
	HysteriaAPIURL  string        `yaml:"hysteria_api_url"` // "http://127.0.0.1:9999"
	HysteriaSecret  string        `yaml:"hysteria_secret"`
}

type XrayAPIItem struct {
	Name   string `yaml:"name"`   // "xray-main" | "xray-secondary"
	Server string `yaml:"server"` // "127.0.0.1:11085"
}

type Route struct {
	AccountSuffix string `yaml:"account_suffix"`
	Outbound      string `yaml:"outbound"`
	StorageKey    string `yaml:"storage_key"`
}

type RoutePair struct {
	Primary   Route `yaml:"primary"`
	Secondary Route `yaml:"secondary"`
}

func DefaultRoutes() RoutePair {
	return RoutePair{Primary: Route{"-primary", "primary", "Primary"}, Secondary: Route{"-secondary", "secondary", "Secondary"}}
}

type SyncerConfig struct {
	HysteriaAuthListen       string    `yaml:"hysteria_auth_listen"`
	Routes                   RoutePair `yaml:"routes"`
	Enabled                  bool      `yaml:"enabled"`
	XrayMainConfig           string    `yaml:"xray_main_config"`       // "/etc/xray/config.json"
	XrayMainService          string    `yaml:"xray_main_service"`      // "xray"
	XraySecondaryConfig      string    `yaml:"xray_secondary_config"`  // "/etc/xray/secondary.json"
	XraySecondaryService     string    `yaml:"xray_secondary_service"` // "xray-secondary"
	HysteriaConfig           string    `yaml:"hysteria_config"`        // "/etc/hysteria/config.yaml"
	HysteriaService          string    `yaml:"hysteria_service"`       // "hysteria-server"
	XrayMainInboundTags      []string  `yaml:"xray_main_inbound_tags"`
	XraySecondaryInboundTags []string  `yaml:"xray_secondary_inbound_tags"`
}

type SubConfig struct {
	PublicBaseURL string `yaml:"public_base_url"` // e.g. "https://sub.example.com"
	TemplatePath  string `yaml:"template_path"`   // e.g. "/etc/vpn-panel/clash.template.yaml"
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := Default()
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.applyDefaults()
	a, b := cfg.Syncer.Routes.Primary, cfg.Syncer.Routes.Secondary
	for _, v := range []Route{a, b} {
		if strings.TrimSpace(v.AccountSuffix) == "" || strings.ContainsAny(v.AccountSuffix, ":. \t\r\n") ||
			strings.TrimSpace(v.Outbound) == "" || v.Outbound == "reject" ||
			strings.TrimSpace(v.StorageKey) == "" ||
			strings.EqualFold(v.StorageKey, "UUIDs") || strings.EqualFold(v.StorageKey, "Personal") {
			return nil, fmt.Errorf("invalid syncer.routes settings")
		}
	}
	if a.AccountSuffix == b.AccountSuffix || a.Outbound == b.Outbound || strings.EqualFold(a.StorageKey, b.StorageKey) {
		return nil, fmt.Errorf("syncer.routes must use distinct account suffixes, outbounds and storage keys")
	}
	return cfg, nil
}

func Default() *Config {
	return &Config{
		Server: ServerConfig{
			ListenAddr:     "127.0.0.1:18080",
			TrustedProxies: []string{"127.0.0.1", "::1"},
			SecureCookie:   false,
			DevMode:        true,
		},
		Database: DatabaseConfig{
			Path: "./data/panel.db",
		},
		Auth: AuthConfig{
			AdminUsername:      "admin",
			SessionTTL:         12 * time.Hour,
			MaxFailuresPerIP:   5,
			LockoutBaseMinutes: 15,
			RateLimitPerMin:    10,
		},
		Collector: CollectorConfig{
			IntervalSeconds: 300,
			XrayBin:         "/usr/local/bin/xray",
			XrayAPIs: []XrayAPIItem{
				{Name: "xray-main", Server: "127.0.0.1:11085"},
				{Name: "xray-secondary", Server: "127.0.0.1:11086"},
			},
			HysteriaAPIURL: "http://127.0.0.1:9999",
		},
		Syncer: SyncerConfig{
			Routes:                   DefaultRoutes(),
			Enabled:                  false,
			XrayMainConfig:           "/etc/xray/config.json",
			XrayMainService:          "xray",
			XraySecondaryConfig:      "/etc/xray/secondary.json",
			XraySecondaryService:     "xray-secondary",
			HysteriaConfig:           "/etc/hysteria/config.yaml",
			HysteriaService:          "hysteria-server",
			XrayMainInboundTags:      []string{"entry-tcp", "entry-ws", "entry-ws-secondary"},
			XraySecondaryInboundTags: []string{"secondary-in"},
		},
		Sub: SubConfig{
			PublicBaseURL: "http://127.0.0.1:18080",
			TemplatePath:  "./clash.template.yaml",
		},
	}
}

func (c *Config) applyDefaults() {
	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = "127.0.0.1:18080"
	}
	if len(c.Server.TrustedProxies) == 0 {
		c.Server.TrustedProxies = []string{"127.0.0.1", "::1"}
	}
	if c.Database.Path == "" {
		c.Database.Path = "./data/panel.db"
	}
	if c.Auth.AdminUsername == "" {
		c.Auth.AdminUsername = "admin"
	}
	if c.Auth.SessionTTL <= 0 {
		c.Auth.SessionTTL = 12 * time.Hour
	}
	if c.Auth.MaxFailuresPerIP <= 0 {
		c.Auth.MaxFailuresPerIP = 5
	}
	if c.Auth.LockoutBaseMinutes <= 0 {
		c.Auth.LockoutBaseMinutes = 15
	}
	if c.Auth.RateLimitPerMin <= 0 {
		c.Auth.RateLimitPerMin = 10
	}
	if c.Collector.IntervalSeconds <= 0 {
		c.Collector.IntervalSeconds = 300
	}
}
