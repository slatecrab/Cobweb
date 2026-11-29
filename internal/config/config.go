package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Role       string            `yaml:"role" json:"role"` // "server" or "probe"
	ConfigFile string            `yaml:"-" json:"config_file"`
	Server     ServerConfig      `yaml:"server,omitempty" json:"server"`
	ProbeHub   ProbeHubConfig    `yaml:"probe_hub,omitempty" json:"probe_hub"`
	Probe      ProbeClientConfig `yaml:"probe,omitempty" json:"probe"`
	Database   DatabaseConfig    `yaml:"database" json:"database"`
	Logging    LoggingConfig     `yaml:"logging" json:"logging"`
	Honeypot   HoneypotConfig    `yaml:"honeypot,omitempty" json:"honeypot"`
	Retention  RetentionCfg      `yaml:"retention" json:"retention"`
	Risk       RiskConfig        `yaml:"risk,omitempty" json:"risk"`
	Security   SecurityConfig    `yaml:"security,omitempty" json:"security"`
}

type ServerConfig struct {
	SystemName            string   `yaml:"system_name" json:"system_name"`
	BindIP                string   `yaml:"bind_ip" json:"bind_ip"`
	Port                  int      `yaml:"port" json:"port"`
	TLSEnabled            bool     `yaml:"tls_enabled" json:"tls_enabled"`
	TLSCertFile           string   `yaml:"tls_cert_file,omitempty" json:"tls_cert_file,omitempty"`
	TLSKeyFile            string   `yaml:"tls_key_file,omitempty" json:"tls_key_file,omitempty"`
	Timezone              string   `yaml:"timezone" json:"timezone"`
	SessionTimeoutMinutes int      `yaml:"session_timeout_minutes" json:"session_timeout_minutes"`
	LoginMaxFailures      int      `yaml:"login_max_failures" json:"login_max_failures"`
	LoginLockoutMinutes   int      `yaml:"login_lockout_minutes" json:"login_lockout_minutes"`
	AllowedCIDRs          []string `yaml:"allowed_cidrs" json:"allowed_cidrs"`
	CookieSecure          bool     `yaml:"cookie_secure" json:"cookie_secure"`
}

type ProbeHubConfig struct {
	BindIP         string `yaml:"bind_ip" json:"bind_ip"`
	Port           int    `yaml:"port" json:"port"`
	TLSEnabled     bool   `yaml:"tls_enabled" json:"tls_enabled"`
	TLSCertFile    string `yaml:"tls_cert_file,omitempty" json:"tls_cert_file,omitempty"`
	TLSKeyFile     string `yaml:"tls_key_file,omitempty" json:"tls_key_file,omitempty"`
	SharedToken    string `yaml:"shared_token,omitempty" json:"shared_token"`
	OfflineSeconds int    `yaml:"offline_seconds" json:"offline_seconds"`
	BinariesDir    string `yaml:"binaries_dir,omitempty" json:"binaries_dir"`
}

type ProbeClientConfig struct {
	ProbeID          string `yaml:"probe_id" json:"probe_id"`
	ProbeIDFile      string `yaml:"probe_id_file" json:"probe_id_file"`
	ProbeName        string `yaml:"probe_name" json:"probe_name"`
	ReportIP         string `yaml:"report_ip" json:"report_ip"`
	Region           string `yaml:"region" json:"region"`
	ServerAddr       string `yaml:"server_addr" json:"server_addr"`
	TLSEnabled       bool   `yaml:"tls_enabled" json:"tls_enabled"`
	TLSFingerprint   string `yaml:"tls_fingerprint,omitempty" json:"tls_fingerprint,omitempty"`
	TLSSkipVerify    bool   `yaml:"tls_skip_verify,omitempty" json:"tls_skip_verify,omitempty"`
	SharedToken      string `yaml:"shared_token" json:"shared_token"`
	HeartbeatSeconds int    `yaml:"heartbeat_seconds" json:"heartbeat_seconds"`
	SyncBatchSize    int    `yaml:"sync_batch_size" json:"sync_batch_size"`
	SyncIntervalMs   int    `yaml:"sync_interval_ms" json:"sync_interval_ms"`
}

type DatabaseConfig struct {
	Path          string `yaml:"path" json:"path"`
	BackupDir     string `yaml:"backup_dir" json:"backup_dir"`
	BusyTimeoutMs int    `yaml:"busy_timeout_ms" json:"busy_timeout_ms"`
	MaxDBSizeMB   int    `yaml:"max_db_size_mb" json:"max_db_size_mb"`
	MaxEventsRows int64  `yaml:"max_events_rows" json:"max_events_rows"`
	CleanupBatch  int    `yaml:"cleanup_batch" json:"cleanup_batch"`
}

type LoggingConfig struct {
	Level  string `yaml:"level" json:"level"`
	Format string `yaml:"format" json:"format"`
}

type ListenerPreset struct {
	Name        string `yaml:"name" json:"name"`
	BindIP      string `yaml:"bind_ip" json:"bind_ip"`
	Port        int    `yaml:"port" json:"port"`
	Protocol    string `yaml:"protocol" json:"protocol"`
	ServiceName string `yaml:"service_name" json:"service_name"`
	Banner      string `yaml:"banner" json:"banner"`
	Enabled     bool   `yaml:"enabled" json:"enabled"`
}

type HoneypotConfig struct {
	DefaultBindIP             string           `yaml:"default_bind_ip" json:"default_bind_ip"`
	MaxConnectionsPerListener int              `yaml:"max_connections_per_listener" json:"max_connections_per_listener"`
	MaxConnectionsPerIP       int              `yaml:"max_connections_per_ip" json:"max_connections_per_ip"`
	ReadTimeoutSeconds        int              `yaml:"read_timeout_seconds" json:"read_timeout_seconds"`
	WriteTimeoutSeconds       int              `yaml:"write_timeout_seconds" json:"write_timeout_seconds"`
	MaxSessionSeconds         int              `yaml:"max_session_seconds" json:"max_session_seconds"`
	MaxHTTPBodyBytes          int64            `yaml:"max_http_body_bytes" json:"max_http_body_bytes"`
	MaxSummaryBytes           int              `yaml:"max_summary_bytes" json:"max_summary_bytes"`
	CertDir                   string           `yaml:"cert_dir" json:"cert_dir"`
	SeedDefaultListeners      bool             `yaml:"seed_default_listeners" json:"seed_default_listeners"`
	Listeners                 []ListenerPreset `yaml:"listeners,omitempty" json:"listeners,omitempty"`
}

type RetentionCfg struct {
	EventDays            int  `yaml:"event_days" json:"event_days"`
	AlertDays            int  `yaml:"alert_days" json:"alert_days"`
	AuditDays            int  `yaml:"audit_days" json:"audit_days"`
	AutoCleanupEnabled   bool `yaml:"auto_cleanup_enabled" json:"auto_cleanup_enabled"`
	CleanupIntervalHours int  `yaml:"cleanup_interval_hours" json:"cleanup_interval_hours"`
}

type RiskConfig struct {
	HalfLifeHours float64 `yaml:"half_life_hours" json:"half_life_hours"`
	MaxScore      float64 `yaml:"max_score" json:"max_score"`
	LowMax        float64 `yaml:"low_max" json:"low_max"`
	MediumMax     float64 `yaml:"medium_max" json:"medium_max"`
	HighMax       float64 `yaml:"high_max" json:"high_max"`
}

type SecurityConfig struct {
	EncryptionKeyFile          string   `yaml:"encryption_key_file" json:"encryption_key_file"`
	WebhookAllowPrivateNetwork bool     `yaml:"webhook_allow_private_network" json:"webhook_allow_private_network"`
	WebhookAllowedHosts        []string `yaml:"webhook_allowed_hosts" json:"webhook_allowed_hosts"`
	WebhookTimeoutSeconds      int      `yaml:"webhook_timeout_seconds" json:"webhook_timeout_seconds"`
	WebhookMaxRetries          int      `yaml:"webhook_max_retries" json:"webhook_max_retries"`
}

func defaultBaseDir(sub string) string {
	if runtime.GOOS == "windows" {
		if exe, err := os.Executable(); err == nil {
			return filepath.Join(filepath.Dir(exe), sub)
		}
		return filepath.Join(".", sub)
	}
	if sub == "probe-data" {
		return "/var/lib/nettrap-probe"
	}
	return "/var/lib/nettrap"
}

func Default() *Config {
	base := defaultBaseDir("data")
	return &Config{
		Role: "server",
		Server: ServerConfig{
			SystemName:            "Cobweb 蛛网 · 分布式蜜罐与安全监测中心",
			BindIP:                "127.0.0.1",
			Port:                  8090,
			TLSEnabled:            false,
			Timezone:              "Asia/Shanghai",
			SessionTimeoutMinutes: 120,
			LoginMaxFailures:      5,
			LoginLockoutMinutes:   15,
			AllowedCIDRs:          []string{},
			CookieSecure:          false,
		},
		ProbeHub: ProbeHubConfig{
			BindIP:         "0.0.0.0",
			Port:           50006,
			TLSEnabled:     true,
			SharedToken:    "",
			OfflineSeconds: 35,
			BinariesDir:    "",
		},
		Probe: ProbeClientConfig{
			ProbeID:          "",
			ProbeIDFile:      filepath.Join(base, "probe.id"),
			ProbeName:        "",
			ReportIP:         "",
			Region:           "默认内网防区",
			ServerAddr:       "127.0.0.1:50006",
			TLSEnabled:       false,
			SharedToken:      "",
			HeartbeatSeconds: 10,
			SyncBatchSize:    200,
			SyncIntervalMs:   1000,
		},
		Database: DatabaseConfig{
			Path:          filepath.Join(base, "nettrap.db"),
			BackupDir:     filepath.Join(base, "backups"),
			BusyTimeoutMs: 15000,
			MaxDBSizeMB:   4096,
			MaxEventsRows: 1000000,
			CleanupBatch:  2500,
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		Honeypot: HoneypotConfig{
			DefaultBindIP:             "0.0.0.0",
			MaxConnectionsPerListener: 256,
			MaxConnectionsPerIP:       16,
			ReadTimeoutSeconds:        10,
			WriteTimeoutSeconds:       10,
			MaxSessionSeconds:         30,
			MaxHTTPBodyBytes:          65536,
			MaxSummaryBytes:           2048,
			CertDir:                   filepath.Join(base, "certs"),
			SeedDefaultListeners:      true,
		},
		Retention: RetentionCfg{
			EventDays:            30,
			AlertDays:            90,
			AuditDays:            180,
			AutoCleanupEnabled:   true,
			CleanupIntervalHours: 4,
		},
		Risk: RiskConfig{
			HalfLifeHours: 24,
			MaxScore:      100,
			LowMax:        19.99,
			MediumMax:     39.99,
			HighMax:       69.99,
		},
		Security: SecurityConfig{
			EncryptionKeyFile:          filepath.Join(base, "master.key"),
			WebhookAllowPrivateNetwork: false,
			WebhookAllowedHosts:        []string{},
			WebhookTimeoutSeconds:      8,
			WebhookMaxRetries:          3,
		},
	}
}

func DefaultProbe() *Config {
	base := defaultBaseDir("probe-data")
	cfg := Default()
	cfg.Role = "probe"
	cfg.Probe.ProbeIDFile = filepath.Join(base, "probe.id")
	cfg.Database.Path = filepath.Join(base, "probe.db")
	cfg.Database.BackupDir = filepath.Join(base, "backups")
	cfg.Database.MaxEventsRows = 250000
	cfg.Honeypot.CertDir = filepath.Join(base, "certs")
	cfg.Honeypot.SeedDefaultListeners = true
	cfg.Security.EncryptionKeyFile = filepath.Join(base, "master.key")
	return cfg
}

func ApplyDataDir(cfg *Config, dataDir string) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	if cfg.Role == "probe" {
		cfg.Database.Path = filepath.Join(dataDir, "probe.db")
		cfg.Probe.ProbeIDFile = filepath.Join(dataDir, "probe.id")
	} else {
		cfg.Database.Path = filepath.Join(dataDir, "server.db")
	}
	cfg.Database.BackupDir = filepath.Join(dataDir, "backups")
	cfg.Honeypot.CertDir = filepath.Join(dataDir, "certs")
	cfg.Security.EncryptionKeyFile = filepath.Join(dataDir, "master.key")
}

func SaveYAML(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	outCfg := *cfg
	if outCfg.Role == "probe" {
		outCfg.Server = ServerConfig{}
		outCfg.ProbeHub = ProbeHubConfig{}
		outCfg.Security = SecurityConfig{}
	} else if outCfg.Role == "server" {
		outCfg.Probe = ProbeClientConfig{}
		outCfg.Honeypot = HoneypotConfig{}
	}
	raw, err := yaml.Marshal(&outCfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0600)
}

func Load(path string) (*Config, error) {
	return LoadForRole(path, "")
}

func LoadForRole(path, forcedRole string) (*Config, error) {
	var cfg *Config
	if forcedRole == "probe" {
		cfg = DefaultProbe()
	} else {
		cfg = Default()
		if forcedRole == "server" {
			cfg.Honeypot.SeedDefaultListeners = false
		}
	}
	cfg.ConfigFile = path

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("read config %s: %w", path, err)
			}
		} else {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse config %s: %w", path, err)
			}
		}
	}
	if forcedRole != "" {
		cfg.Role = forcedRole
	}

	applyEnvOverrides(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyEnvOverrides(cfg *Config) {
	if v := strings.TrimSpace(os.Getenv("NETTRAP_ROLE")); v != "" {
		cfg.Role = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_BIND_IP")); v != "" {
		cfg.Server.BindIP = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_PORT")); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.Server.Port = p
		}
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_HUB_BIND_IP")); v != "" {
		cfg.ProbeHub.BindIP = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_HUB_PORT")); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.ProbeHub.Port = p
		}
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_BINARIES_DIR")); v != "" {
		cfg.ProbeHub.BinariesDir = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_PROBE_TOKEN")); v != "" {
		cfg.ProbeHub.SharedToken = v
		cfg.Probe.SharedToken = v
	}
	if v := strings.TrimSpace(os.Getenv("COBWEB_PROBE_TOKEN")); v != "" {
		cfg.ProbeHub.SharedToken = v
		cfg.Probe.SharedToken = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_TLS_PIN")); v != "" {
		cfg.Probe.TLSFingerprint = v
		cfg.Probe.TLSEnabled = true
	}
	if v := strings.TrimSpace(os.Getenv("COBWEB_TLS_PIN")); v != "" {
		cfg.Probe.TLSFingerprint = v
		cfg.Probe.TLSEnabled = true
	}
	if v := strings.TrimSpace(os.Getenv("COBWEB_TLS_SKIP_VERIFY")); v == "true" || v == "1" {
		cfg.Probe.TLSEnabled = true
		cfg.Probe.TLSSkipVerify = true
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_TLS_SKIP_VERIFY")); v == "true" || v == "1" {
		cfg.Probe.TLSEnabled = true
		cfg.Probe.TLSSkipVerify = true
	}
	if v := strings.TrimSpace(os.Getenv("COBWEB_HTTPS")); v == "true" || v == "1" {
		cfg.Server.TLSEnabled = true
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_SERVER_ADDR")); v != "" {
		cfg.Probe.ServerAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_PROBE_ID")); v != "" {
		cfg.Probe.ProbeID = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_PROBE_NAME")); v != "" {
		cfg.Probe.ProbeName = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_PROBE_REGION")); v != "" {
		cfg.Probe.Region = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_DB_PATH")); v != "" {
		cfg.Database.Path = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_BACKUP_DIR")); v != "" {
		cfg.Database.BackupDir = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_CERT_DIR")); v != "" {
		cfg.Honeypot.CertDir = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_KEY_FILE")); v != "" {
		cfg.Security.EncryptionKeyFile = v
	}
	if v := strings.TrimSpace(os.Getenv("NETTRAP_ALLOW_PRIVATE_WEBHOOK")); v == "true" || v == "1" {
		cfg.Security.WebhookAllowPrivateNetwork = true
	}
}

func (c *Config) Validate() error {
	if c.Role == "" {
		c.Role = "server"
	}
	if c.Role == "probe" {
		// Probe does not run Web console or ProbeHub; ignore zeroed server/probe_hub sections in probe.yaml
		if c.Server.Port <= 0 {
			c.Server.Port = 8090
		}
	} else {
		if c.Server.Port <= 0 {
			c.Server.Port = 8090
		}
		if c.Server.Port < 1 || c.Server.Port > 65535 {
			return fmt.Errorf("invalid server.port: %d", c.Server.Port)
		}
	}
	if c.ProbeHub.Port <= 0 {
		c.ProbeHub.Port = 50006
	}
	if c.ProbeHub.Port < 1 || c.ProbeHub.Port > 65535 {
		return fmt.Errorf("invalid probe_hub.port: %d", c.ProbeHub.Port)
	}
	if c.ProbeHub.OfflineSeconds <= 0 {
		c.ProbeHub.OfflineSeconds = 35
	}
	if c.Probe.HeartbeatSeconds <= 0 {
		c.Probe.HeartbeatSeconds = 10
	}
	if c.Probe.SyncBatchSize <= 0 || c.Probe.SyncBatchSize > 1000 {
		c.Probe.SyncBatchSize = 200
	}
	if c.Probe.SyncIntervalMs <= 0 {
		c.Probe.SyncIntervalMs = 1000
	}
	if strings.TrimSpace(c.Database.Path) == "" {
		return errors.New("database.path must not be empty")
	}
	if c.Database.BusyTimeoutMs <= 0 {
		c.Database.BusyTimeoutMs = 15000
	}
	if c.Database.MaxDBSizeMB <= 0 {
		if c.Role == "probe" {
			c.Database.MaxDBSizeMB = 1024
		} else {
			c.Database.MaxDBSizeMB = 4096
		}
	}
	if c.Database.MaxEventsRows <= 0 {
		c.Database.MaxEventsRows = 1000000
	}
	if c.Database.CleanupBatch <= 0 {
		c.Database.CleanupBatch = 2500
	}
	if c.Server.SessionTimeoutMinutes <= 0 {
		c.Server.SessionTimeoutMinutes = 120
	}
	if c.Server.LoginMaxFailures <= 0 {
		c.Server.LoginMaxFailures = 5
	}
	if c.Server.LoginLockoutMinutes <= 0 {
		c.Server.LoginLockoutMinutes = 15
	}
	if c.Honeypot.MaxConnectionsPerListener <= 0 {
		c.Honeypot.MaxConnectionsPerListener = 256
	}
	if c.Honeypot.MaxConnectionsPerIP <= 0 {
		c.Honeypot.MaxConnectionsPerIP = 16
	}
	if c.Honeypot.ReadTimeoutSeconds <= 0 {
		c.Honeypot.ReadTimeoutSeconds = 10
	}
	if c.Honeypot.WriteTimeoutSeconds <= 0 {
		c.Honeypot.WriteTimeoutSeconds = 10
	}
	if c.Honeypot.MaxSessionSeconds <= 0 {
		c.Honeypot.MaxSessionSeconds = 30
	}
	if c.Honeypot.MaxHTTPBodyBytes <= 0 {
		c.Honeypot.MaxHTTPBodyBytes = 65536
	}
	if c.Honeypot.MaxSummaryBytes <= 0 {
		c.Honeypot.MaxSummaryBytes = 2048
	}
	if c.Risk.HalfLifeHours <= 0 {
		c.Risk.HalfLifeHours = 24
	}
	if c.Risk.MaxScore <= 0 {
		c.Risk.MaxScore = 100
	}
	if c.Risk.LowMax <= 0 {
		c.Risk.LowMax = 19.99
	}
	if c.Risk.MediumMax <= 0 {
		c.Risk.MediumMax = 39.99
	}
	if c.Risk.HighMax <= 0 {
		c.Risk.HighMax = 69.99
	}
	return nil
}
