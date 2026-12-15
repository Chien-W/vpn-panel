package syncer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"

	"vpn-panel/internal/config"
	"vpn-panel/internal/db"
)

type Syncer struct {
	mu      sync.Mutex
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
}

// SyncAll serializes config sync, stages & validates ALL target configs before replacing any file,
// preserves original file permissions, verifies service health after restart, and rolls back all on failure.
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

	if s.cfg.HysteriaConfig != "" {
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
	// Phase 2: Atomic swap & restart with full rollback on any error
	var applied []*stagedFile
	rollbackAll := func(cause error) error {
		var rbErrs []string
		for _, sf := range applied {
			if wErr := os.WriteFile(sf.cfgPath, sf.origRaw, sf.origPerm); wErr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("restore %s: %v", sf.cfgPath, wErr))
			}
			if rErr := exec.Command("systemctl", "restart", sf.serviceName).Run(); rErr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("restart %s: %v", sf.serviceName, rErr))
			}
		}
		if len(rbErrs) > 0 {
			return fmt.Errorf("%w (rollback errors: %s)", cause, strings.Join(rbErrs, "; "))
		}
		return fmt.Errorf("%w (all configs rolled back)", cause)
	}

	for _, sf := range staged {
		if current, err := os.ReadFile(sf.cfgPath); err != nil || !bytes.Equal(current, sf.origRaw) {
			return rollbackAll(fmt.Errorf("concurrent configuration change"))
		}
		if err := os.Rename(sf.tmpPath, sf.cfgPath); err != nil {
			return rollbackAll(fmt.Errorf("swap %s: %w", sf.cfgPath, err))
		}
		sf.tmpPath = ""
		applied = append(applied, sf)

		if err := exec.Command("systemctl", "restart", sf.serviceName).Run(); err != nil {
			return rollbackAll(fmt.Errorf("restart %s: %w", sf.serviceName, err))
		}
		time.Sleep(time.Second)
		out, err := exec.Command("systemctl", "is-active", sf.serviceName).Output()
		if err != nil || strings.TrimSpace(string(out)) != "active" {
			return rollbackAll(fmt.Errorf("service %s not active after restart", sf.serviceName))
		}
	}
	if err := commit(); err != nil {
		return rollbackAll(err)
	}
	return nil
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

	tagSet := make(map[string]bool, len(targetTags))
	matchedTags := make(map[string]bool, len(targetTags))
	for _, t := range targetTags {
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
	_ = tmpFile.Chmod(info.Mode().Perm())
	_ = tmpFile.Close()

	if _, err := exec.Command(s.xrayBin, "run", "-test", "-format", "json", "-c", tmpPath).CombinedOutput(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("xray config validation failed: %w", err)
	}

	return &stagedFile{
		cfgPath:     cfgPath,
		tmpPath:     tmpPath,
		origRaw:     raw,
		origPerm:    info.Mode().Perm(),
		serviceName: serviceName,
	}, nil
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
	_ = tmpFile.Chmod(info.Mode().Perm())
	_ = tmpFile.Close()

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
