package model

import "time"

// Event levels & Alert levels
const (
	LevelInfo     = "INFO"
	LevelLow      = "LOW"
	LevelMedium   = "MEDIUM"
	LevelHigh     = "HIGH"
	LevelCritical = "CRITICAL"
)

// Risk levels
const (
	RiskLow      = "LOW"
	RiskMedium   = "MEDIUM"
	RiskHigh     = "HIGH"
	RiskCritical = "CRITICAL"
)

// Listener statuses
const (
	ListenerRunning          = "Running"
	ListenerStopped          = "Stopped"
	ListenerFailed           = "Failed"
	ListenerPortConflict     = "Port Conflict"
	ListenerPermissionDenied = "Permission Denied"
	ListenerConfigError      = "Configuration Error"
)

// Probe statuses
const (
	ProbeOnline  = "online"
	ProbeOffline = "offline"
)

// Event types
const (
	EventTCPConnection       = "TCP Connection"
	EventServiceProbe        = "Service Probe"
	EventHTTPRequest         = "HTTP Request"
	EventSSHProbe            = "SSH Probe"
	EventFTPProbe            = "FTP Probe"
	EventSMBProbe            = "SMB Probe"
	EventRDPProbe            = "RDP Probe"
	EventRedisProbe          = "Redis Probe"
	EventMSSQLProbe          = "MSSQL Probe"
	EventMySQLProbe          = "MySQL Probe"
	EventPostgresProbe       = "PostgreSQL Probe"
	EventOracleProbe         = "Oracle Probe"
	EventNacosProbe          = "Nacos Probe"
	EventPortScan            = "Port Scan"
	EventMultiPortScan       = "Multi-Port Scan"
	EventHighFrequencyAccess = "High Frequency Access"
	EventWebPathScan         = "Web Path Scan"
	EventProtocolAnomaly     = "Protocol Anomaly"
	EventSuspiciousBehavior  = "Suspicious Behavior"
	EventSuspiciousAttack    = "Suspicious Attack"
	EventCustomRuleMatch     = "Custom Rule Match"
	EventProbeOffline        = "Probe Offline"
)

// Whitelist modes
const (
	WhitelistIgnore  = "ignore"
	WhitelistLogOnly = "log_only"
)

type WhitelistEntry struct {
	ID        int64     `json:"id"`
	IPOrCIDR  string    `json:"ip_or_cidr"`
	Name      string    `json:"name"`
	Mode      string    `json:"mode"` // ignore, log_only
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Alert statuses
const (
	AlertUnhandled  = "unhandled"
	AlertProcessing = "processing"
	AlertResolved   = "resolved"
	AlertIgnored    = "ignored"
)

type ProbeNode struct {
	ProbeID          string    `json:"probe_id"`
	ProbeName        string    `json:"probe_name"`
	Hostname         string    `json:"hostname"`
	IPAddress        string    `json:"ip_address"`
	Region           string    `json:"region"`
	OS               string    `json:"os"`
	Arch             string    `json:"arch"`
	Version          string    `json:"version"`
	Status           string    `json:"status"` // online, offline
	UptimeSeconds    int64     `json:"uptime_seconds"`
	Goroutines       int       `json:"goroutines"`
	MemoryAllocMB    float64   `json:"memory_alloc_mb"`
	DBSizeBytes      int64     `json:"db_size_bytes"`
	RunningListeners int       `json:"running_listeners"`
	TotalListeners   int       `json:"total_listeners"`
	LocalEvents      int64     `json:"local_events"`
	LocalAlerts      int64     `json:"local_alerts"`
	ServerEvents     int64     `json:"server_events"`
	ServerAlerts     int64     `json:"server_alerts"`
	LastHeartbeatAt  time.Time `json:"last_heartbeat_at"`
	RegisteredAt     time.Time `json:"registered_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type ProbeCommand struct {
	ID          int64          `json:"id"`
	ProbeID     string         `json:"probe_id"`
	CommandType string         `json:"command_type"`
	Payload     map[string]any `json:"payload"`
	Status      string         `json:"status"` // pending, delivered
	CreatedAt   time.Time      `json:"created_at"`
}

type User struct {
	ID                int64      `json:"id"`
	Username          string     `json:"username"`
	PasswordHash      string     `json:"-"`
	Role              string     `json:"role"`
	IsActive          bool       `json:"is_active"`
	FailedAttempts    int        `json:"failed_attempts"`
	LockedUntil       *time.Time `json:"locked_until,omitempty"`
	PasswordChangedAt time.Time  `json:"password_changed_at"`
	LastLoginAt       *time.Time `json:"last_login_at,omitempty"`
	LastLoginIP       string     `json:"last_login_ip"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type Session struct {
	ID         string    `json:"id"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username,omitempty"`
	CSRFToken  string    `json:"csrf_token,omitempty"`
	IPAddress  string    `json:"ip_address"`
	UserAgent  string    `json:"user_agent"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	CreatedAt  time.Time `json:"created_at"`
	IsCurrent  bool      `json:"is_current,omitempty"`
}

type Listener struct {
	ID                int64      `json:"id"`
	ProbeID           string     `json:"probe_id"`
	ProbeName         string     `json:"probe_name"`
	Name              string     `json:"name"`
	BindIP            string     `json:"bind_ip"`
	Port              int        `json:"port"`
	Protocol          string     `json:"protocol"`
	ServiceName       string     `json:"service_name"`
	Enabled           bool       `json:"enabled"`
	AutoStart         bool       `json:"auto_start"`
	Banner            string     `json:"banner"`
	SimulationPolicy  string     `json:"simulation_policy"`
	CustomPageName    string     `json:"custom_page_name,omitempty"`
	Status            string     `json:"status"`
	LastError         string     `json:"last_error"`
	StartedAt         *time.Time `json:"started_at,omitempty"`
	ActiveConnections int64      `json:"active_connections"`
	TotalConnections  int64      `json:"total_connections"`
	TotalEvents       int64      `json:"total_events"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type WebHoneypotPage struct {
	Scope         string    `json:"scope"` // "global" or "listener:<probe_id>:<port>" (synced to probe as "port:<port>")
	FileName      string    `json:"file_name"`
	HTMLContent   string    `json:"html_content,omitempty"`
	ContentSHA256 string    `json:"content_sha256"`
	SizeBytes     int       `json:"size_bytes"`
	IsDefault     bool      `json:"is_default,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type Event struct {
	EventID         string            `json:"event_id"`
	ProbeID         string            `json:"probe_id"`
	ProbeName       string            `json:"probe_name"`
	ProbeIP         string            `json:"probe_ip"`
	EventType       string            `json:"event_type"`
	EventLevel      string            `json:"event_level"`
	SourceIP        string            `json:"source_ip"`
	SourcePort      int               `json:"source_port"`
	DestinationIP   string            `json:"destination_ip"`
	DestinationPort int               `json:"destination_port"`
	Protocol        string            `json:"protocol"`
	ServiceName     string            `json:"service_name"`
	ListenerID      int64             `json:"listener_id"`
	Timestamp       time.Time         `json:"timestamp"`
	DurationMs      int64             `json:"duration_ms"`
	SessionID       string            `json:"session_id"`
	RequestMethod   string            `json:"request_method,omitempty"`
	RequestURI      string            `json:"request_uri,omitempty"`
	QueryString     string            `json:"query_string,omitempty"`
	UserAgent       string            `json:"user_agent,omitempty"`
	Referer         string            `json:"referer,omitempty"`
	Hostname        string            `json:"hostname,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	TLSVersion      string            `json:"tls_version,omitempty"`
	TLSSNI          string            `json:"tls_sni,omitempty"`
	TLSInfo         map[string]any    `json:"tls_info,omitempty"`
	ClientBanner    string            `json:"client_banner,omitempty"`
	CommandType     string            `json:"command_type,omitempty"`
	AuthUsername    string            `json:"auth_username,omitempty"`
	AuthAttempts    int               `json:"auth_attempts,omitempty"`
	StatusCode      int               `json:"status_code,omitempty"`
	BodySize        int64             `json:"body_size,omitempty"`
	RequestSummary  string            `json:"request_summary"`
	RawDataSummary  string            `json:"raw_data_summary"`
	Extra           map[string]any    `json:"extra,omitempty"`
	DetectionRule   string            `json:"detection_rule,omitempty"`
	RiskScore       float64           `json:"risk_score"`
	Tags            []string          `json:"tags"`
	EventStatus     string            `json:"event_status"`
	Synced          bool              `json:"synced,omitempty"`
}

type BehaviorEvent struct {
	ID           string    `json:"id"`
	ProbeID      string    `json:"probe_id"`
	BehaviorName string    `json:"behavior_name"`
	EventType    string    `json:"event_type"`
	EventLevel   string    `json:"event_level"`
	Description  string    `json:"description"`
	SourceIP     string    `json:"source_ip"`
	RuleID       int64     `json:"rule_id"`
	RuleName     string    `json:"rule_name"`
	EventCount   int       `json:"event_count"`
	Ports        []int     `json:"ports"`
	Services     []string  `json:"services"`
	EventIDs     []string  `json:"event_ids"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	RiskDelta    float64   `json:"risk_delta"`
	AlertID      int64     `json:"alert_id"`
	CreatedAt    time.Time `json:"created_at"`
}

type AlertHandleRecord struct {
	Operator  string    `json:"operator"`
	Status    string    `json:"status"`
	Note      string    `json:"note"`
	HandledAt time.Time `json:"handled_at"`
}

type Alert struct {
	ID              int64               `json:"id"`
	AlertUID        string              `json:"alert_uid"`
	ProbeID         string              `json:"probe_id"`
	ProbeName       string              `json:"probe_name"`
	ProbeIP         string              `json:"probe_ip"`
	Title           string              `json:"title"`
	AlertLevel      string              `json:"alert_level"`
	AlertStatus     string              `json:"alert_status"`
	Fingerprint     string              `json:"fingerprint"`
	SourceIP        string              `json:"source_ip"`
	DestinationIP   string              `json:"destination_ip"`
	DestinationPort int                 `json:"destination_port"`
	Ports           []int               `json:"ports"`
	Services        []string            `json:"services"`
	EventType       string              `json:"event_type"`
	RuleID          int64               `json:"rule_id"`
	RuleName        string              `json:"rule_name"`
	BehaviorEventID string              `json:"behavior_event_id"`
	EventCount      int                 `json:"event_count"`
	EventIDs        []string            `json:"event_ids,omitempty"`
	RiskScore       float64             `json:"risk_score"`
	Summary         string              `json:"summary"`
	Notes           string              `json:"notes"`
	HandleHistory   []AlertHandleRecord `json:"handle_history"`
	FirstSeen       time.Time           `json:"first_seen"`
	LastSeen        time.Time           `json:"last_seen"`
	CreatedAt       time.Time           `json:"created_at"`
	UpdatedAt       time.Time           `json:"updated_at"`
	Synced          bool                `json:"synced,omitempty"`
}

type DetectionRule struct {
	ID               int64          `json:"id"`
	Code             string         `json:"code"`
	Name             string         `json:"name"`
	Description      string         `json:"description"`
	RuleType         string         `json:"rule_type"`
	WindowSeconds    int            `json:"window_seconds"`
	Threshold        int            `json:"threshold"`
	Condition        map[string]any `json:"condition"`
	EventLevel       string         `json:"event_level"`
	RiskScore        float64        `json:"risk_score"`
	GenerateAlert    bool           `json:"generate_alert"`
	AggregateEnabled bool           `json:"aggregate_enabled"`
	CooldownSeconds  int            `json:"cooldown_seconds"`
	Enabled          bool           `json:"enabled"`
	IsBuiltin        bool           `json:"is_builtin"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

type IPTag struct {
	ID         int64     `json:"id"`
	SourceIP   string    `json:"source_ip"`
	Tag        string    `json:"tag"`
	SourceType string    `json:"source_type"`
	Reason     string    `json:"reason"`
	CreatedAt  time.Time `json:"created_at"`
}

type IPProfile struct {
	SourceIP                   string             `json:"source_ip"`
	ProbeIDs                   []string           `json:"probe_ids"`
	FirstSeen                  time.Time          `json:"first_seen"`
	LastSeen                   time.Time          `json:"last_seen"`
	TotalEvents                int64              `json:"total_events"`
	TotalAlerts                int64              `json:"total_alerts"`
	DistinctPortsCount         int                `json:"distinct_ports_count"`
	DistinctPorts              []int              `json:"distinct_ports"`
	DistinctServicesCount      int                `json:"distinct_services_count"`
	DistinctServices           []string           `json:"distinct_services"`
	DistinctEventTypes         map[string]int64   `json:"distinct_event_types"`
	DistinctURIsCount          int                `json:"distinct_uris_count"`
	ConnectionCount            int64              `json:"connection_count"`
	ScanCount                  int64              `json:"scan_count"`
	AuthenticationAttemptCount int64              `json:"authentication_attempt_count"`
	AnomalyCount               int64              `json:"anomaly_count"`
	CurrentRiskScore           float64            `json:"current_risk_score"`
	ScoreBreakdown             map[string]float64 `json:"score_breakdown"`
	MaxRiskScore               float64            `json:"max_risk_score"`
	RiskLevel                  string             `json:"risk_level"`
	BehaviorTags               []string           `json:"behavior_tags"`
	TagDetails                 []IPTag            `json:"tag_details,omitempty"`
	LastDecayAt                time.Time          `json:"last_decay_at"`
	LastEventID                string             `json:"last_event_id"`
	LastEventSummary           string             `json:"last_event_summary"`
	LastAlertID                int64              `json:"last_alert_id"`
	UpdatedAt                  time.Time          `json:"updated_at"`
}

type IPRiskHistory struct {
	ID              int64     `json:"id"`
	SourceIP        string    `json:"source_ip"`
	ScoreBefore     float64   `json:"score_before"`
	ScoreAfter      float64   `json:"score_after"`
	Delta           float64   `json:"delta"`
	RiskLevel       string    `json:"risk_level"`
	TriggerBehavior string    `json:"trigger_behavior"`
	RuleName        string    `json:"rule_name"`
	EventID         string    `json:"event_id"`
	DecayApplied    float64   `json:"decay_applied"`
	CreatedAt       time.Time `json:"created_at"`
}

type TimelineItem struct {
	ID              int64     `json:"id"`
	ProbeID         string    `json:"probe_id"`
	ProbeName       string    `json:"probe_name"`
	SourceIP        string    `json:"source_ip"`
	EntryType       string    `json:"entry_type"`
	RefID           string    `json:"ref_id"`
	EventType       string    `json:"event_type"`
	EventLevel      string    `json:"event_level"`
	DestinationPort int       `json:"destination_port"`
	ServiceName     string    `json:"service_name"`
	RuleName        string    `json:"rule_name"`
	Summary         string    `json:"summary"`
	AlertID         int64     `json:"alert_id"`
	EventCount      int       `json:"event_count"`
	Folded          bool      `json:"folded"`
	ChildEventIDs   []string  `json:"child_event_ids,omitempty"`
	OccurredAt      time.Time `json:"occurred_at"`
	EndAt           time.Time `json:"end_at"`
}

type NotificationChannel struct {
	ID              int64              `json:"id"`
	Name            string             `json:"name"`
	ChannelType     string             `json:"channel_type"`
	WebhookURL      string             `json:"webhook_url"`
	MaskedURL       string             `json:"masked_url"`
	HasSecret       bool               `json:"has_secret"`
	SecretEncrypted string             `json:"-"`
	Headers         map[string]string  `json:"headers"`
	Template        string             `json:"template"`
	Enabled         bool               `json:"enabled"`
	CooldownSeconds int                `json:"cooldown_seconds"`
	Rules           []NotificationRule `json:"rules,omitempty"`
	CreatedAt       time.Time          `json:"created_at"`
	UpdatedAt       time.Time          `json:"updated_at"`
}

type NotificationRule struct {
	ID            int64     `json:"id"`
	ChannelID     int64     `json:"channel_id"`
	Name          string    `json:"name"`
	MinAlertLevel string    `json:"min_alert_level"`
	EventTypes    []string  `json:"event_types"`
	Ports         []int     `json:"ports"`
	Services      []string  `json:"services"`
	RuleIDs       []int64   `json:"rule_ids"`
	SourceIPs     []string  `json:"source_ips"`
	MinRiskScore  float64   `json:"min_risk_score"`
	RiskLevels    []string  `json:"risk_levels"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type NotificationLog struct {
	ID              int64      `json:"id"`
	ChannelID       int64      `json:"channel_id"`
	ChannelName     string     `json:"channel_name"`
	ChannelType     string     `json:"channel_type"`
	AlertID         int64      `json:"alert_id"`
	Title           string     `json:"title"`
	PayloadSummary  string     `json:"payload_summary"`
	Status          string     `json:"status"`
	HTTPStatus      int        `json:"http_status"`
	ResponseSummary string     `json:"response_summary"`
	ErrorMessage    string     `json:"error_message"`
	RetryCount      int        `json:"retry_count"`
	MaxRetries      int        `json:"max_retries"`
	NextRetryAt     *time.Time `json:"next_retry_at,omitempty"`
	SentAt          *time.Time `json:"sent_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

type SystemSetting struct {
	Key         string    `json:"key"`
	Value       string    `json:"value"`
	Category    string    `json:"category"`
	Description string    `json:"description"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type AuditLog struct {
	ID        int64     `json:"id"`
	UserID    int64     `json:"user_id"`
	Username  string    `json:"username"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource"`
	Detail    string    `json:"detail"`
	SourceIP  string    `json:"source_ip"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

type SecurityCheckItem struct {
	ID          int64     `json:"id"`
	BatchID     string    `json:"batch_id"`
	CheckCode   string    `json:"check_code"`
	CheckName   string    `json:"check_name"`
	Status      string    `json:"status"`
	Description string    `json:"description"`
	RiskDetail  string    `json:"risk_detail"`
	Suggestion  string    `json:"suggestion"`
	CheckedAt   time.Time `json:"checked_at"`
}

type BackgroundTask struct {
	ID           string         `json:"id"`
	TaskType     string         `json:"task_type"`
	Status       string         `json:"status"`
	Params       map[string]any `json:"params"`
	Result       map[string]any `json:"result"`
	ErrorMessage string         `json:"error_message"`
	StartedAt    time.Time      `json:"started_at"`
	FinishedAt   *time.Time     `json:"finished_at,omitempty"`
}
