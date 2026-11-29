package probe

import "nettrap/internal/model"

const TokenHeader = "X-NetTrap-Probe-Token"

type RegisterRequest struct {
	ProbeID   string           `json:"probe_id"`
	ProbeName string           `json:"probe_name"`
	Hostname  string           `json:"hostname"`
	IPAddress string           `json:"ip_address"`
	Region    string           `json:"region"`
	OS        string           `json:"os"`
	Arch      string           `json:"arch"`
	Version   string           `json:"version"`
	Listeners []model.Listener `json:"listeners"`
}

type RegisterResponse struct {
	Accepted      bool                    `json:"accepted"`
	RulesHash     string                  `json:"rules_hash"`
	Rules         []model.DetectionRule   `json:"rules"`
	WhitelistHash string                  `json:"whitelist_hash,omitempty"`
	Whitelist     []model.WhitelistEntry  `json:"whitelist,omitempty"`
	WebPageHash   string                  `json:"web_page_hash,omitempty"`
	WebPages      []model.WebHoneypotPage `json:"web_pages,omitempty"`
	Listeners     []model.Listener        `json:"listeners"`
}

type HeartbeatRequest struct {
	ProbeID       string           `json:"probe_id"`
	ProbeName     string           `json:"probe_name"`
	Hostname      string           `json:"hostname"`
	IPAddress     string           `json:"ip_address"`
	Region        string           `json:"region"`
	OS            string           `json:"os"`
	Arch          string           `json:"arch"`
	Version       string           `json:"version"`
	UptimeSeconds int64            `json:"uptime_seconds"`
	Goroutines    int              `json:"goroutines"`
	MemoryAllocMB float64          `json:"memory_alloc_mb"`
	DBSizeBytes   int64            `json:"db_size_bytes"`
	LocalEvents   int64            `json:"local_events"`
	LocalAlerts   int64            `json:"local_alerts"`
	RulesHash     string           `json:"rules_hash"`
	WhitelistHash string           `json:"whitelist_hash,omitempty"`
	WebPageHash   string           `json:"web_page_hash,omitempty"`
	Listeners     []model.Listener `json:"listeners"`
}

type HeartbeatResponse struct {
	ServerTime    string                  `json:"server_time"`
	Commands      []model.ProbeCommand    `json:"commands"`
	RulesHash     string                  `json:"rules_hash"`
	Rules         []model.DetectionRule   `json:"rules,omitempty"`
	WhitelistHash string                  `json:"whitelist_hash,omitempty"`
	Whitelist     []model.WhitelistEntry  `json:"whitelist,omitempty"`
	WebPageHash   string                  `json:"web_page_hash,omitempty"`
	WebPagesSync  bool                    `json:"web_pages_sync,omitempty"`
	WebPages      []model.WebHoneypotPage `json:"web_pages,omitempty"`
}

type TelemetryBatchRequest struct {
	ProbeID   string         `json:"probe_id"`
	ProbeName string         `json:"probe_name"`
	ProbeIP   string         `json:"probe_ip"`
	Events    []*model.Event `json:"events"`
	Alerts    []*model.Alert `json:"alerts"`
}

type TelemetryBatchResponse struct {
	AckEventIDs  []string `json:"ack_event_ids"`
	AckAlertUIDs []string `json:"ack_alert_uids"`
}
