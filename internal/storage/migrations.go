package storage

import (
	"database/sql"
	"fmt"
	"time"
)

type migration struct {
	version int
	name    string
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		name:    "init_core_19_tables_and_indexes",
		sql: `
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    is_active INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until DATETIME,
    password_changed_at DATETIME NOT NULL,
    last_login_at DATETIME,
    last_login_ip TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    expires_at DATETIME NOT NULL,
    last_seen_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS listeners (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    bind_ip TEXT NOT NULL DEFAULT '0.0.0.0',
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    service_name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    auto_start INTEGER NOT NULL DEFAULT 1,
    banner TEXT NOT NULL DEFAULT '',
    simulation_policy TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'Stopped',
    last_error TEXT NOT NULL DEFAULT '',
    started_at DATETIME,
    total_connections INTEGER NOT NULL DEFAULT 0,
    total_events INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE(bind_ip, port)
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    event_level TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    source_port INTEGER NOT NULL,
    destination_ip TEXT NOT NULL,
    destination_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    service_name TEXT NOT NULL,
    listener_id INTEGER NOT NULL DEFAULT 0,
    timestamp DATETIME NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    session_id TEXT NOT NULL,
    request_method TEXT NOT NULL DEFAULT '',
    request_uri TEXT NOT NULL DEFAULT '',
    query_string TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    referer TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    headers_json TEXT NOT NULL DEFAULT '{}',
    tls_version TEXT NOT NULL DEFAULT '',
    tls_sni TEXT NOT NULL DEFAULT '',
    tls_info_json TEXT NOT NULL DEFAULT '{}',
    client_banner TEXT NOT NULL DEFAULT '',
    command_type TEXT NOT NULL DEFAULT '',
    auth_username TEXT NOT NULL DEFAULT '',
    auth_attempts INTEGER NOT NULL DEFAULT 0,
    status_code INTEGER NOT NULL DEFAULT 0,
    body_size INTEGER NOT NULL DEFAULT 0,
    request_summary TEXT NOT NULL DEFAULT '',
    raw_data_summary TEXT NOT NULL DEFAULT '',
    extra_json TEXT NOT NULL DEFAULT '{}',
    detection_rule TEXT NOT NULL DEFAULT '',
    risk_score REAL NOT NULL DEFAULT 0,
    tags_json TEXT NOT NULL DEFAULT '[]',
    event_status TEXT NOT NULL DEFAULT 'recorded'
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_src_time ON events(source_ip, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_dst_ip_time ON events(destination_ip, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_port_time ON events(destination_port, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_type_level_time ON events(event_type, event_level, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_service_time ON events(service_name, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);

CREATE TABLE IF NOT EXISTS behavior_events (
    id TEXT PRIMARY KEY,
    behavior_name TEXT NOT NULL,
    event_type TEXT NOT NULL,
    event_level TEXT NOT NULL,
    description TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    rule_id INTEGER NOT NULL DEFAULT 0,
    rule_name TEXT NOT NULL DEFAULT '',
    event_count INTEGER NOT NULL DEFAULT 1,
    ports_json TEXT NOT NULL DEFAULT '[]',
    services_json TEXT NOT NULL DEFAULT '[]',
    event_ids_json TEXT NOT NULL DEFAULT '[]',
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    risk_delta REAL NOT NULL DEFAULT 0,
    alert_id INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_behavior_events_src_time ON behavior_events(source_ip, last_seen DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    alert_level TEXT NOT NULL,
    alert_status TEXT NOT NULL DEFAULT 'unhandled',
    fingerprint TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL DEFAULT '',
    destination_port INTEGER NOT NULL DEFAULT 0,
    ports_json TEXT NOT NULL DEFAULT '[]',
    services_json TEXT NOT NULL DEFAULT '[]',
    event_type TEXT NOT NULL,
    rule_id INTEGER NOT NULL DEFAULT 0,
    rule_name TEXT NOT NULL DEFAULT '',
    behavior_event_id TEXT NOT NULL DEFAULT '',
    event_count INTEGER NOT NULL DEFAULT 1,
    risk_score REAL NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    handle_history_json TEXT NOT NULL DEFAULT '[]',
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_status_time ON alerts(alert_status, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(source_ip, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(fingerprint, alert_status);
CREATE INDEX IF NOT EXISTS idx_alerts_level_time ON alerts(alert_level, last_seen DESC);

CREATE TABLE IF NOT EXISTS alert_event_relations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    UNIQUE(alert_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_alert_event_rel_event ON alert_event_relations(event_id);

CREATE TABLE IF NOT EXISTS detection_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    window_seconds INTEGER NOT NULL DEFAULT 60,
    threshold INTEGER NOT NULL DEFAULT 5,
    condition_json TEXT NOT NULL DEFAULT '{}',
    event_level TEXT NOT NULL DEFAULT 'MEDIUM',
    risk_score REAL NOT NULL DEFAULT 10,
    generate_alert INTEGER NOT NULL DEFAULT 1,
    aggregate_enabled INTEGER NOT NULL DEFAULT 1,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    enabled INTEGER NOT NULL DEFAULT 1,
    is_builtin INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_profiles (
    source_ip TEXT PRIMARY KEY,
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    total_events INTEGER NOT NULL DEFAULT 0,
    total_alerts INTEGER NOT NULL DEFAULT 0,
    distinct_ports_count INTEGER NOT NULL DEFAULT 0,
    distinct_ports_json TEXT NOT NULL DEFAULT '[]',
    distinct_services_count INTEGER NOT NULL DEFAULT 0,
    distinct_services_json TEXT NOT NULL DEFAULT '[]',
    distinct_event_types_json TEXT NOT NULL DEFAULT '{}',
    distinct_uris_count INTEGER NOT NULL DEFAULT 0,
    connection_count INTEGER NOT NULL DEFAULT 0,
    scan_count INTEGER NOT NULL DEFAULT 0,
    authentication_attempt_count INTEGER NOT NULL DEFAULT 0,
    anomaly_count INTEGER NOT NULL DEFAULT 0,
    current_risk_score REAL NOT NULL DEFAULT 0,
    raw_score_breakdown_json TEXT NOT NULL DEFAULT '{}',
    max_risk_score REAL NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'LOW',
    last_decay_at DATETIME NOT NULL,
    last_event_id TEXT NOT NULL DEFAULT '',
    last_event_summary TEXT NOT NULL DEFAULT '',
    last_alert_id INTEGER NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ip_profiles_risk ON ip_profiles(current_risk_score DESC, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_ip_profiles_last_seen ON ip_profiles(last_seen DESC);

CREATE TABLE IF NOT EXISTS ip_tags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    tag TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'auto',
    reason TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    UNIQUE(source_ip, tag)
);
CREATE INDEX IF NOT EXISTS idx_ip_tags_ip ON ip_tags(source_ip);

CREATE TABLE IF NOT EXISTS ip_risk_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    score_before REAL NOT NULL,
    score_after REAL NOT NULL,
    delta REAL NOT NULL,
    risk_level TEXT NOT NULL,
    trigger_behavior TEXT NOT NULL,
    rule_name TEXT NOT NULL DEFAULT '',
    event_id TEXT NOT NULL DEFAULT '',
    decay_applied REAL NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_risk_history_ip_time ON ip_risk_history(source_ip, created_at DESC);

CREATE TABLE IF NOT EXISTS timeline_relations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    entry_type TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    event_level TEXT NOT NULL,
    destination_port INTEGER NOT NULL DEFAULT 0,
    service_name TEXT NOT NULL DEFAULT '',
    rule_name TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    alert_id INTEGER NOT NULL DEFAULT 0,
    event_count INTEGER NOT NULL DEFAULT 1,
    occurred_at DATETIME NOT NULL,
    end_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_timeline_ip_time ON timeline_relations(source_ip, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_timeline_occurred ON timeline_relations(occurred_at DESC);

CREATE TABLE IF NOT EXISTS notification_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    webhook_url TEXT NOT NULL,
    secret_encrypted TEXT NOT NULL DEFAULT '',
    headers_json TEXT NOT NULL DEFAULT '{}',
    template TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    cooldown_seconds INTEGER NOT NULL DEFAULT 60,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id INTEGER NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    min_alert_level TEXT NOT NULL DEFAULT 'MEDIUM',
    event_types_json TEXT NOT NULL DEFAULT '[]',
    ports_json TEXT NOT NULL DEFAULT '[]',
    services_json TEXT NOT NULL DEFAULT '[]',
    rule_ids_json TEXT NOT NULL DEFAULT '[]',
    source_ips_json TEXT NOT NULL DEFAULT '[]',
    min_risk_score REAL NOT NULL DEFAULT 0,
    risk_levels_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id INTEGER NOT NULL,
    channel_name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    alert_id INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL,
    payload_summary TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER NOT NULL DEFAULT 0,
    response_summary TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 3,
    next_retry_at DATETIME,
    sent_at DATETIME,
    created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notify_logs_status_time ON notification_logs(status, created_at DESC);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL DEFAULT 0,
    username TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    detail TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_time ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS security_check_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    check_code TEXT NOT NULL,
    check_name TEXT NOT NULL,
    status TEXT NOT NULL,
    description TEXT NOT NULL,
    risk_detail TEXT NOT NULL,
    suggestion TEXT NOT NULL,
    checked_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_seccheck_batch_time ON security_check_results(batch_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS background_tasks (
    id TEXT PRIMARY KEY,
    task_type TEXT NOT NULL,
    status TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT NOT NULL DEFAULT '',
    started_at DATETIME NOT NULL,
    finished_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_bg_tasks_started ON background_tasks(started_at DESC);
`,
	},
	{
		version: 2,
		name:    "probe_split_and_high_volume_optimizations",
		sql: `
-- 1. Probe Registry & Command Queue
CREATE TABLE IF NOT EXISTS probes (
    probe_id TEXT PRIMARY KEY,
    probe_name TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'online',
    uptime_seconds INTEGER NOT NULL DEFAULT 0,
    goroutines INTEGER NOT NULL DEFAULT 0,
    memory_alloc_mb REAL NOT NULL DEFAULT 0,
    db_size_bytes INTEGER NOT NULL DEFAULT 0,
    running_listeners INTEGER NOT NULL DEFAULT 0,
    total_listeners INTEGER NOT NULL DEFAULT 0,
    local_events INTEGER NOT NULL DEFAULT 0,
    local_alerts INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_at DATETIME NOT NULL,
    registered_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_probes_status_hb ON probes(status, last_heartbeat_at DESC);

CREATE TABLE IF NOT EXISTS probe_commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    probe_id TEXT NOT NULL,
    command_type TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    created_at DATETIME NOT NULL,
    delivered_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_probe_cmds_pending ON probe_commands(probe_id, status, id ASC);

-- 2. Rebuild listeners table so multiple probes can listen on the same port (UNIQUE(probe_id, bind_ip, port))
CREATE TABLE IF NOT EXISTS listeners_v2 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    probe_id TEXT NOT NULL DEFAULT 'local',
    probe_name TEXT NOT NULL DEFAULT '本地探针',
    name TEXT NOT NULL,
    bind_ip TEXT NOT NULL DEFAULT '0.0.0.0',
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    service_name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    auto_start INTEGER NOT NULL DEFAULT 1,
    banner TEXT NOT NULL DEFAULT '',
    simulation_policy TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'Stopped',
    last_error TEXT NOT NULL DEFAULT '',
    started_at DATETIME,
    total_connections INTEGER NOT NULL DEFAULT 0,
    total_events INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE(probe_id, bind_ip, port)
);
INSERT INTO listeners_v2(id, probe_id, probe_name, name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy, status, last_error, started_at, total_connections, total_events, created_at, updated_at)
SELECT id, 'local', '本地探针', name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy, status, last_error, started_at, total_connections, total_events, created_at, updated_at FROM listeners;
DROP TABLE listeners;
ALTER TABLE listeners_v2 RENAME TO listeners;
CREATE INDEX IF NOT EXISTS idx_listeners_probe ON listeners(probe_id, port ASC);

-- 3. Add probe metadata & outbox sync flags to events, alerts, behavior_events, timeline_relations, ip_profiles
ALTER TABLE events ADD COLUMN probe_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE events ADD COLUMN probe_name TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN probe_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN synced INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_events_probe_time ON events(probe_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_probe_src_time ON events(probe_id, source_ip, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_unsynced ON events(synced, timestamp ASC) WHERE synced = 0;

ALTER TABLE alerts ADD COLUMN probe_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE alerts ADD COLUMN probe_name TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN probe_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN synced INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_alerts_probe_status_time ON alerts(probe_id, alert_status, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_unsynced ON alerts(synced, updated_at ASC) WHERE synced = 0;

ALTER TABLE behavior_events ADD COLUMN probe_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE timeline_relations ADD COLUMN probe_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE timeline_relations ADD COLUMN probe_name TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_timeline_probe_time ON timeline_relations(probe_id, occurred_at DESC);

ALTER TABLE ip_profiles ADD COLUMN probe_ids_json TEXT NOT NULL DEFAULT '[]';

-- 4. High-volume O(1) materialized counters & hourly metrics to prevent full-table COUNT(1) freezes
CREATE TABLE IF NOT EXISTS stats_counters (
    metric_key TEXT PRIMARY KEY,
    metric_val INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS hourly_metrics (
    hour_bucket TEXT NOT NULL,
    probe_id TEXT NOT NULL,
    events_count INTEGER NOT NULL DEFAULT 0,
    alerts_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(hour_bucket, probe_id)
);
CREATE INDEX IF NOT EXISTS idx_hourly_metrics_bucket ON hourly_metrics(hour_bucket DESC);

-- Initialize counters from any pre-existing data
INSERT OR REPLACE INTO stats_counters(metric_key, metric_val)
VALUES ('events:all', (SELECT COUNT(1) FROM events));
INSERT OR REPLACE INTO stats_counters(metric_key, metric_val)
VALUES ('alerts:all', (SELECT COUNT(1) FROM alerts));
`,
	},
	{
		version: 3,
		name:    "probe_exclusive_access_tokens",
		sql: `
CREATE TABLE IF NOT EXISTS probe_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT '',
    os_arch TEXT NOT NULL DEFAULT '',
    token_prefix TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0,
    last_used_at DATETIME,
    created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_probe_tokens_hash ON probe_tokens(token_hash, enabled);
`,
	},
	{
		version: 4,
		name:    "cobweb_brand_ip_whitelist_and_tls_settings",
		sql: `
CREATE TABLE IF NOT EXISTS ip_whitelist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_or_cidr TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'log_only',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ip_whitelist_enabled ON ip_whitelist(enabled);

UPDATE system_settings
SET value = 'Cobweb 蛛网 · 分布式蜜罐与安全监测中心'
WHERE key = 'system_name' AND value IN ('NetTrap 分布式蜜罐与安全监测中心', 'NetTrap 内网蜜罐与安全监测平台');
`,
	},
	{
		version: 5,
		name:    "web_honeypot_custom_html_pages",
		sql: `
CREATE TABLE IF NOT EXISTS web_honeypot_pages (
    scope TEXT PRIMARY KEY,
    file_name TEXT NOT NULL DEFAULT '',
    html_content TEXT NOT NULL DEFAULT '',
    content_sha256 TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL
);
`,
	},
}

func (s *Store) migrate() error {
	s.WriteMu.Lock()
	defer s.WriteMu.Unlock()

	_, err := s.WriteDB.Exec(`
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at DATETIME NOT NULL
);`)
	if err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	for _, m := range migrations {
		var exists int
		err := s.WriteDB.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists)
		if err != nil {
			return fmt.Errorf("check migration %d: %w", m.version, err)
		}
		if exists > 0 {
			continue
		}

		tx, err := s.WriteDB.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("exec migration %d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)`,
			m.version, m.name, time.Now().UTC()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}

	return s.seedDefaultsLocked()
}

func DefaultListenerTemplates() []struct {
	Name    string
	Port    int
	Proto   string
	Service string
	Banner  string
} {
	return []struct {
		Name    string
		Port    int
		Proto   string
		Service string
		Banner  string
	}{
		{"FTP 蜜罐服务", 21, "ftp", "FTP", "220 ProFTPD 1.3.8 Server (Internal FTP)"},
		{"SSH 蜜罐服务", 22, "ssh", "SSH", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"},
		{"HTTP Web 蜜罐", 80, "http", "HTTP", "nginx/1.24.0"},
		{"HTTPS 安全网关蜜罐", 443, "https", "HTTPS", "nginx/1.24.0"},
		{"SMB 文件共享蜜罐", 445, "smb", "SMB", "Samba 4.17.12-Ubuntu"},
		{"MSSQL 数据库蜜罐", 1433, "mssql", "MSSQL", "Microsoft SQL Server 2019 (RTM) - 15.0.2000.5"},
		{"Oracle TNS 数据库蜜罐", 1521, "oracle", "Oracle", "TNSLSNR for Linux: Version 19.0.0.0.0"},
		{"MySQL 数据库蜜罐", 3306, "mysql", "MySQL", "8.0.36-0ubuntu0.22.04.1"},
		{"RDP 远程桌面蜜罐", 3389, "rdp", "RDP", "Microsoft Terminal Services"},
		{"PostgreSQL 数据库蜜罐", 5432, "postgresql", "PostgreSQL", "PostgreSQL 16.2"},
		{"Redis 缓存服务蜜罐", 6379, "redis", "Redis", "Redis 7.0.12"},
		{"Web 管控台蜜罐", 8080, "http", "HTTP-8080", "Apache-Coyote/1.1"},
		{"HTTPS 备用控制台蜜罐", 8443, "https", "HTTPS-8443", "openresty/1.21.4.2"},
		{"Nacos 注册配置中心蜜罐", 8848, "nacos", "Nacos", "Nacos-Server/2.2.3"},
	}
}

func (s *Store) seedDefaultsLocked() error {
	now := time.Now().UTC()
	tx, err := s.WriteDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	defaultSettings := []struct {
		key, val, cat, desc string
	}{
		{"system_name", s.cfg.Server.SystemName, "general", "平台显示名称"},
		{"timezone", s.cfg.Server.Timezone, "general", "系统时区"},
		{"web_https_enabled", fmt.Sprintf("%v", s.cfg.Server.TLSEnabled), "security", "Web 管理控制台强制 HTTPS 开关"},
		{"probe_offline_alert_enabled", "true", "probe", "探针心跳失联离线自动告警与推送开关"},
		{"probe_hub_port", fmt.Sprintf("%d", s.cfg.ProbeHub.Port), "probe", "探针心跳通信监听端口"},
		{"retention_event_days", fmt.Sprintf("%d", s.cfg.Retention.EventDays), "retention", "普通事件保留天数"},
		{"retention_alert_days", fmt.Sprintf("%d", s.cfg.Retention.AlertDays), "retention", "告警保留天数"},
		{"retention_audit_days", fmt.Sprintf("%d", s.cfg.Retention.AuditDays), "retention", "审计日志保留天数"},
		{"max_events_rows", fmt.Sprintf("%d", s.cfg.Database.MaxEventsRows), "retention", "单库最大保留事件条数(超水位自动滚动淘汰)"},
		{"auto_cleanup_enabled", fmt.Sprintf("%v", s.cfg.Retention.AutoCleanupEnabled), "retention", "自动日志清理开关"},
		{"risk_half_life_hours", fmt.Sprintf("%.1f", s.cfg.Risk.HalfLifeHours), "risk", "风险评分时间衰减半衰期(小时)"},
		{"risk_max_score", "100", "risk", "风险分值上限"},
		{"risk_threshold_low", "19.99", "risk", "低风险上限"},
		{"risk_threshold_medium", "39.99", "risk", "中风险上限"},
		{"risk_threshold_high", "69.99", "risk", "高风险上限"},
		{"score_tcp_connect", "1", "risk_weights", "单次普通连接初始分值"},
		{"score_service_probe", "3", "risk_weights", "服务探测初始分值"},
		{"score_web_scan_path", "5", "risk_weights", "HTTP常见扫描路径初始分值"},
		{"score_high_frequency", "5", "risk_weights", "高频访问初始分值"},
		{"score_protocol_anomaly", "10", "risk_weights", "异常协议初始分值"},
		{"score_multi_port_scan", "15", "risk_weights", "多端口扫描初始分值"},
		{"score_high_freq_auth", "15", "risk_weights", "高频认证尝试初始分值"},
		{"score_redis_dangerous", "15", "risk_weights", "Redis异常命令尝试初始分值"},
		{"score_multi_service_scan", "25", "risk_weights", "多服务连续探测初始分值"},
	}

	for _, ds := range defaultSettings {
		if _, err := tx.Exec(`
INSERT OR IGNORE INTO system_settings(key, value, category, description, updated_at)
VALUES (?, ?, ?, ?, ?)`, ds.key, ds.val, ds.cat, ds.desc, now); err != nil {
			return err
		}
	}

	if s.cfg.Honeypot.SeedDefaultListeners {
		var listenerCount int
		if err := tx.QueryRow(`SELECT COUNT(1) FROM listeners`).Scan(&listenerCount); err != nil {
			return err
		}
		if listenerCount == 0 {
			bindIP := s.cfg.Honeypot.DefaultBindIP
			if bindIP == "" {
				bindIP = "0.0.0.0"
			}
			probeID := s.cfg.Probe.ProbeID
			if probeID == "" {
				probeID = "local"
			}
			probeName := s.cfg.Probe.ProbeName
			if probeName == "" {
				probeName = "本地探针"
			}
			if len(s.cfg.Honeypot.Listeners) > 0 {
				for _, cl := range s.cfg.Honeypot.Listeners {
					bIP := cl.BindIP
					if bIP == "" {
						bIP = bindIP
					}
					svc := cl.ServiceName
					if svc == "" {
						svc = cl.Protocol
					}
					en := 1
					if !cl.Enabled {
						en = 0
					}
					if _, err := tx.Exec(`
INSERT OR IGNORE INTO listeners(probe_id, probe_name, name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy, status, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', 'Stopped', ?, ?)`,
						probeID, probeName, cl.Name, bIP, cl.Port, cl.Protocol, svc, en, en, cl.Banner, now, now); err != nil {
						return err
					}
				}
			} else {
				for _, dl := range DefaultListenerTemplates() {
					if _, err := tx.Exec(`
INSERT INTO listeners(probe_id, probe_name, name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy, status, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, '{}', 'Stopped', ?, ?)`,
						probeID, probeName, dl.Name, bindIP, dl.Port, dl.Proto, dl.Service, dl.Banner, now, now); err != nil {
						return err
					}
				}
			}
		}
	}

	var ruleCount int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM detection_rules`).Scan(&ruleCount); err != nil {
		return err
	}
	if ruleCount == 0 {
		builtinRules := []struct {
			code, name, desc, rtype, level string
			win, thresh, cooldown          int
			score                          float64
			cond                           string
		}{
			{"RULE_MULTI_PORT_SCAN", "多端口扫描检测", "同一来源 IP 在时间窗口内访问多个不同蜜罐端口", "multi_port_scan", "HIGH", 30, 4, 180, 15, "{}"},
			{"RULE_MULTI_SERVICE_SCAN", "多服务连续探测", "同一来源 IP 在短时间内连续探测多个不同类型服务", "multi_service_scan", "CRITICAL", 60, 4, 300, 25, "{}"},
			{"RULE_HIGH_FREQ_PORT", "单端口高频连接", "同一来源 IP 短时间内高频连接同一端口", "high_freq_port", "MEDIUM", 30, 10, 180, 5, "{}"},
			{"RULE_HIGH_FREQ_HTTP", "HTTP 高频请求探测", "同一来源 IP 短时间内发送大量 HTTP/HTTPS 请求或探测多个 URI", "high_freq_http", "MEDIUM", 30, 12, 180, 5, "{}"},
			{"RULE_WEB_PATH_SCAN", "Web 敏感路径扫描", "同一来源 IP 访问常见敏感目录、配置文件或漏洞路径", "web_path_scan", "HIGH", 60, 2, 180, 5, "{}"},
			{"RULE_HIGH_FREQ_AUTH", "高频认证暴力破解", "同一来源 IP 在 SSH/FTP/Redis/HTTP 服务上连续提交认证凭据", "high_freq_auth", "HIGH", 60, 3, 240, 15, "{}"},
			{"RULE_PROTOCOL_ANOMALY", "异常协议交互检测", "客户端发送畸形报文、非预期协议握手或超长畸形载荷", "protocol_anomaly", "MEDIUM", 60, 2, 180, 10, "{}"},
			{"RULE_REDIS_DANGEROUS", "Redis 高危命令尝试", "检测到 CONFIG SET、SLAVEOF、REPLICAOF、MODULE LOAD、FLUSHALL、EVAL 等高危命令", "redis_dangerous_cmd", "CRITICAL", 60, 1, 180, 15, "{}"},
			{"RULE_DISTRIBUTED_SCAN", "多源集中访问同一服务", "多个不同来源 IP 在短时间内集中访问同一蜜罐端口或服务", "distributed_port_scan", "HIGH", 60, 4, 300, 12, "{}"},
		}
		for _, r := range builtinRules {
			if _, err := tx.Exec(`
INSERT INTO detection_rules(code, name, description, rule_type, window_seconds, threshold, condition_json, event_level, risk_score, generate_alert, aggregate_enabled, cooldown_seconds, enabled, is_builtin, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, 1, 1, ?, ?)`,
				r.code, r.name, r.desc, r.rtype, r.win, r.thresh, r.cond, r.level, r.score, r.cooldown, now, now); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

func scanNullableTime(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	t := nt.Time
	return &t
}
