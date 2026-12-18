package syncer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"text/template"

	"gopkg.in/yaml.v3"

	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

type Syncer struct {
	mu      sync.Mutex
	hy      *hyLive
	cfg     config.SyncerConfig
	subCfg  config.SubConfig
	xrayBin string
	devMode bool
}

func New(cfg config.SyncerConfig, subCfg config.SubConfig, xrayBin string, devMode bool) *Syncer {
	return &Syncer{cfg: cfg, subCfg: subCfg, xrayBin: xrayBin, devMode: devMode}
}

type stagedFile struct {
	cfgPath     string
	tmpPath     string
	origRaw     []byte
	origPerm    os.FileMode
	serviceName string
	tags        []string
	installed   []byte
}

// SyncAll serializes config sync, stages & validates ALL target configs before replacing any file,
// preserves original file permissions, checks runtime credentials, and rolls back on failure.
func (s *Syncer) SyncAll(users []db.User) error {
	return s.Apply(users, false, func() error { return nil })
}

// Apply commits the pending database change only after all services are healthy.
func (s *Syncer) Apply(users []db.User, preview bool, commit func() error) error {
	if !s.cfg.Enabled && !preview {
		return commit()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	enabled := make([]db.User, 0, len(users))
	for _, u := range users {
		if u.Enabled {
			enabled = append(enabled, u)
		}
	}

	var staged []*stagedFile
	cleanupTmp := func() {
		for _, sf := range staged {
			if sf.tmpPath != "" {
				_ = os.Remove(sf.tmpPath)
			}
		}
	}
	defer cleanupTmp()

	// Phase 1: Stage & validate all configs before touching live files
	sfMain, err := s.stageXrayFile(s.cfg.XrayMainConfig, s.cfg.XrayMainInboundTags, s.cfg.XrayMainService, enabled)
	if err != nil {
		return fmt.Errorf("stage xray-main: %w", err)
	}
	staged = append(staged, sfMain)

	if s.cfg.XraySecondaryConfig != "" {
		sfSecondary, err := s.stageXrayFile(s.cfg.XraySecondaryConfig, s.cfg.XraySecondaryInboundTags, s.cfg.XraySecondaryService, enabled)
		if err != nil {
			return fmt.Errorf("stage xray-secondary: %w", err)
		}
		staged = append(staged, sfSecondary)
	}

	if s.cfg.HysteriaConfig != "" && s.cfg.HysteriaAuthListen != "" {
		if err := s.checkHy(); err != nil {
			return err
		}
		if !preview && s.hy == nil {
			return errors.New("Hysteria2 动态认证尚未启动")
		}
		if active, err := credentials(enabled); err != nil {
			return err
		} else if preview && s.hy != nil && !maps.Equal(*s.hy.current.Load(), active) {
			return errors.New("Hysteria2 credentials differ from database")
		}
	} else if s.cfg.HysteriaConfig != "" {
		if !preview {
			return fmt.Errorf("Hysteria2 动态认证尚未配置，已取消变更")
		}
		sfHy2, err := s.stageHysteria(s.cfg.HysteriaConfig, s.cfg.HysteriaService, enabled)
		if err != nil {
			return fmt.Errorf("stage hysteria2: %w", err)
		}
		staged = append(staged, sfHy2)
	}

	if preview {
		for _, sf := range staged {
			rendered, err := os.ReadFile(sf.tmpPath)
			if err != nil {
				return err
			}
			if !equivalent(sf.origRaw, rendered, strings.HasSuffix(sf.cfgPath, ".json")) {
				return fmt.Errorf("preview differs for %s", sf.serviceName)
			}
		}
		return nil
	}
	return s.publish(staged, enabled, commit)
}

func (s *Syncer) stageXrayFile(cfgPath string, targetTags []string, serviceName string, users []db.User) (*stagedFile, error) {
	info, err := os.Stat(cfgPath)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}

	if len(targetTags) == 0 {
		return nil, errors.New("no managed inbound tags")
	}
	tagSet := make(map[string]bool, len(targetTags))
	matchedTags := make(map[string]bool, len(targetTags))
	for _, t := range targetTags {
		if tagSet[t] || t == "" {
			return nil, errors.New("invalid managed inbound tag")
		}
		tagSet[t] = true
	}

	inbounds, _ := doc["inbounds"].([]any)
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := ib["tag"].(string)
		if !tagSet[tag] {
			continue
		}
		if matchedTags[tag] {
			return nil, errors.New("duplicate inbound tag")
		}
		matchedTags[tag] = true
		settings, _ := ib["settings"].(map[string]any)
		if settings == nil {
			settings = map[string]any{}
			ib["settings"] = settings
		}

		// Determine REALITY vision flow explicitly from streamSettings.security instead of guessing from client[0]
		flow := ""
		if ss, ok := ib["streamSettings"].(map[string]any); ok {
			if sec, _ := ss["security"].(string); sec == "reality" {
				flow = "xtls-rprx-vision"
			}
		}

		newClients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			c := map[string]any{
				"id":    u.UUID(tag),
				"email": u.Username + "@vpn",
				"level": 0,
			}
			if flow != "" {
				c["flow"] = flow
			}
			newClients = append(newClients, c)
		}
		settings["clients"] = newClients
	}

	for _, t := range targetTags {
		if !matchedTags[t] {
			return nil, fmt.Errorf("expected inbound tag %q not found in %s", t, cfgPath)
		}
	}

	outBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}

	// Preserve .json extension + pass -format json so Xray 26.x always recognizes JSON format
	tmpFile, err := os.CreateTemp(filepath.Dir(cfgPath), ".xray-panel-*.json")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(outBytes); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := errors.Join(tmpFile.Chmod(info.Mode().Perm()), tmpFile.Close()); err != nil {
		os.Remove(tmpPath)
		return nil, err
	}

	if _, err := exec.Command(s.xrayBin, "run", "-test", "-format", "json", "-c", tmpPath).CombinedOutput(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("xray config validation failed: %w", err)
	}

	return &stagedFile{
		cfgPath:     cfgPath,
		tmpPath:     tmpPath,
		origRaw:     raw,
		origPerm:    info.Mode().Perm(),
		serviceName: serviceName, tags: targetTags,
	}, nil
}

func (s *Syncer) checkHy() error {
	addr := s.cfg.HysteriaAuthListen
	if !local(addr) {
		return errors.New("Hysteria2 动态认证需要独立的本机监听地址")
	}
	data, err := os.ReadFile(s.cfg.HysteriaConfig)
	if err != nil {
		return err
	}
	var doc struct {
		Auth struct {
			Type string
			HTTP struct{ URL string }
		}
		ACL struct{ Rules []map[string]any }
	}
	if yaml.Unmarshal(data, &doc) != nil || doc.Auth.Type != "http" || doc.Auth.HTTP.URL != "http://"+addr+"/auth" {
		return errors.New("Hysteria2 未切换到本机 HTTP 认证")
	}
	routes := s.cfg.Routes
	if routes == (config.RoutePair{}) {
		routes = config.DefaultRoutes()
	}
	rules := doc.ACL.Rules
	if len(rules) != 3 || !maps.Equal(rules[2], map[string]any{"outbound": "reject"}) {
		return errors.New("Hysteria2 缺少默认拒绝规则")
	}
	for i, route := range []config.Route{routes.Primary, routes.Secondary} {
		expr := []string{`auth.id startsWith "p/"`, `auth.id startsWith "s/"`}[i]
		if !maps.Equal(rules[i], map[string]any{"outbound": route.Outbound, "match": expr}) {
			return errors.New("Hysteria2 动态路由规则不一致")
		}
	}
	return nil
}

func (s *Syncer) stageHysteria(cfgPath, serviceName string, users []db.User) (*stagedFile, error) {
	info, err := os.Stat(cfgPath)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}

	if err := configureHy(doc, users, s.cfg.Routes); err != nil {
		return nil, err
	}

	outBytes, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(cfgPath), ".hy2-panel-*.yaml")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(outBytes); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := errors.Join(tmpFile.Chmod(info.Mode().Perm()), tmpFile.Close()); err != nil {
		os.Remove(tmpPath)
		return nil, err
	}

	return &stagedFile{
		cfgPath:     cfgPath,
		tmpPath:     tmpPath,
		origRaw:     raw,
		origPerm:    info.Mode().Perm(),
		serviceName: serviceName,
	}, nil
}

type SubTemplateData struct {
	Account          *db.User
	Username         string
	DisplayName      string
	XrayUUID         string
	Hy2UserPrimary   string
	Hy2UserSecondary string
	Hy2Password      string
}

const devFallbackClashTemplate = `# Generated by vpn-panel (dev mode) for user: {{.Username}}
mixed-port: 7890
allow-lan: false
mode: Rule
proxies:
  - name: Primary-Hy2
    type: hysteria2
    server: 192.0.2.1
    port: 443
    password: {{yamlQuote (printf "%s:%s" .Hy2UserPrimary .Hy2Password)}}
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Primary-Hy2]
rules:
  - MATCH,PROXY
`

func yamlQuote(s string) string {
	b, err := yaml.Marshal(s)
	if err != nil {
		return `""`
	}
	return strings.TrimSpace(string(b))
}

func (s *Syncer) RenderClashSub(u *db.User) (string, error) {
	var tmplSrc string
	if s.subCfg.TemplatePath != "" {
		b, err := os.ReadFile(s.subCfg.TemplatePath)
		if err == nil && len(b) > 0 {
			tmplSrc = string(b)
		} else if !s.devMode {
			return "", fmt.Errorf("subscription template %s not available: %w", s.subCfg.TemplatePath, err)
		}
	}
	if tmplSrc == "" {
		if !s.devMode {
			return "", fmt.Errorf("subscription template_path is required in production mode")
		}
		tmplSrc = devFallbackClashTemplate
	}

	tpl, err := template.New("clash").Funcs(template.FuncMap{
		"yamlQuote": yamlQuote,
	}).Option("missingkey=error").Parse(tmplSrc)
	if err != nil {
		return "", err
	}
	data := SubTemplateData{
		Account:          u,
		Username:         u.Username,
		DisplayName:      u.DisplayName,
		XrayUUID:         u.XrayUUID,
		Hy2UserPrimary:   u.Hy(false).Name,
		Hy2UserSecondary: u.Hy(true).Name,
		Hy2Password:      u.Hy2Password,
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}
