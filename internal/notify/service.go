package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

var levelOrder = map[string]int{
	model.LevelInfo:     1,
	model.LevelLow:      2,
	model.LevelMedium:   3,
	model.LevelHigh:     4,
	model.LevelCritical: 5,
}

type job struct {
	logID   int64
	channel model.NotificationChannel
	alert   *model.Alert
}

type Service struct {
	store  *storage.Store
	cfg    *config.Config
	keyBox *crypto.KeyBox

	queue     chan job
	cdMu      sync.Mutex
	cooldowns map[string]time.Time // channelID|fingerprint -> until

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewService(store *storage.Store, cfg *config.Config, keyBox *crypto.KeyBox) *Service {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		store:     store,
		cfg:       cfg,
		keyBox:    keyBox,
		queue:     make(chan job, 1024),
		cooldowns: make(map[string]time.Time),
		cancel:    cancel,
	}
	s.wg.Add(2)
	go s.workerLoop(ctx)
	go s.retryLoop(ctx)
	return s
}

func (s *Service) Close() {
	s.cancel()
	s.wg.Wait()
}

// ValidateWebhookURL enforces scheme & SSRF host/IP restrictions before saving or sending.
func (s *Service) ValidateWebhookURL(rawURL string) error {
	return s.validateURLWithLANOption(rawURL, false)
}

func (s *Service) validateURLWithLANOption(rawURL string, allowLAN bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("URL 必须为合法的 http 或 https 地址")
	}
	host := strings.ToLower(u.Hostname())
	for _, allowed := range s.cfg.Security.WebhookAllowedHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return nil
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := s.checkIPAllowedWithLAN(ip, allowLAN); err != nil {
			return err
		}
	} else if !s.cfg.Security.WebhookAllowPrivateNetwork && !allowLAN {
		if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return errors.New("SSRF 防护拦截：禁止访问本地或内网保留主机名 (如为自建内网服务请开启【允许局域网内网地址】)")
		}
	}
	return nil
}

func (s *Service) checkIPAllowed(ip net.IP) error {
	return s.checkIPAllowedWithLAN(ip, false)
}

func (s *Service) checkIPAllowedWithLAN(ip net.IP, allowLAN bool) error {
	// Link-local cloud metadata (169.254.169.254 / fe80::) & unspecified/multicast are ALWAYS blocked unconditionally
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return fmt.Errorf("SSRF 防护拦截：禁止访问链路本地或云元数据地址 (%s)", ip.String())
	}
	if !s.cfg.Security.WebhookAllowPrivateNetwork && !allowLAN {
		if ip.IsLoopback() || ip.IsPrivate() {
			return fmt.Errorf("SSRF 防护拦截：默认禁止访问回环或局域网私有地址 (%s)，若为家庭/内网自建服务请勾选【允许局域网内网地址】", ip.String())
		}
	}
	return nil
}

func (s *Service) safeHTTPClient() *http.Client {
	return s.safeHTTPClientWithLAN(false)
}

func (s *Service) safeHTTPClientWithLAN(allowLAN bool) *http.Client {
	timeout := time.Duration(s.cfg.Security.WebhookTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			hostAllowed := false
			for _, allowed := range s.cfg.Security.WebhookAllowedHosts {
				if strings.EqualFold(strings.TrimSpace(allowed), host) {
					hostAllowed = true
					break
				}
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("DNS 解析失败: %w", err)
			}
			var selected net.IP
			for _, ipAddr := range ips {
				if hostAllowed || s.checkIPAllowedWithLAN(ipAddr.IP, allowLAN) == nil {
					selected = ipAddr.IP
					break
				}
			}
			if selected == nil {
				return nil, fmt.Errorf("SSRF 防护拦截：目标解析地址不允许访问 (%s)", ips[0].IP.String())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(selected.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Prevent open-redirect SSRF bypass
		},
	}
}

type ChannelInput struct {
	Name            string                  `json:"name"`
	ChannelType     string                  `json:"channel_type"`
	WebhookURL      string                  `json:"webhook_url"`
	Secret          string                  `json:"secret"`
	Headers         map[string]string       `json:"headers"`
	Template        string                  `json:"template"`
	Enabled         bool                    `json:"enabled"`
	CooldownSeconds int                     `json:"cooldown_seconds"`
	Rules           []model.NotificationRule `json:"rules"`
}

func (s *Service) CreateChannel(in ChannelInput) (*model.NotificationChannel, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.ChannelType = strings.ToLower(strings.TrimSpace(in.ChannelType))
	if in.Name == "" {
		return nil, errors.New("通知渠道名称不能为空")
	}
	if _, ok := supportedChannelTypes[in.ChannelType]; !ok {
		return nil, errors.New("不支持的通知渠道类型")
	}
	if in.Headers == nil {
		in.Headers = map[string]string{}
	}
	switch in.ChannelType {
	case "email":
		sc, summaryURL, err := extractSMTPConfig(in.Headers, in.Secret)
		if err != nil {
			return nil, err
		}
		if err := s.validateSMTPHost(sc.Host, in.Headers["allow_lan"] == "true"); err != nil {
			return nil, err
		}
		in.WebhookURL = summaryURL
	case "bark", "telegram", "ntfy", "gotify":
		summaryURL, normSecret, err := s.validateAndNormalizeProvider(in.ChannelType, in.Headers, in.Secret, false)
		if err != nil {
			return nil, err
		}
		in.WebhookURL = summaryURL
		in.Secret = normSecret
	default:
		if err := s.validateURLWithLANOption(in.WebhookURL, in.Headers["allow_lan"] == "true"); err != nil {
			return nil, err
		}
	}
	encSecret := ""
	if strings.TrimSpace(in.Secret) != "" {
		var err error
		encSecret, err = s.keyBox.Encrypt(strings.TrimSpace(in.Secret))
		if err != nil {
			return nil, err
		}
	}
	if in.CooldownSeconds < 0 {
		in.CooldownSeconds = 60
	}
	headersJSON, _ := json.Marshal(in.Headers)
	now := time.Now().UTC()

	s.store.WriteMu.Lock()
	res, err := s.store.WriteDB.Exec(`
INSERT INTO notification_channels(name, channel_type, webhook_url, secret_encrypted, headers_json, template, enabled, cooldown_seconds, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.Name, in.ChannelType, strings.TrimSpace(in.WebhookURL), encSecret, string(headersJSON), in.Template,
		boolInt(in.Enabled), in.CooldownSeconds, now, now)
	if err != nil {
		s.store.WriteMu.Unlock()
		return nil, err
	}
	chID, _ := res.LastInsertId()
	s.replaceRulesLocked(chID, in.Rules, now)
	s.store.WriteMu.Unlock()

	return s.GetChannel(chID)
}

func (s *Service) UpdateChannel(id int64, in ChannelInput) (*model.NotificationChannel, error) {
	cur, err := s.getChannelInternal(id)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = cur.Name
	}
	if in.ChannelType == "" {
		in.ChannelType = cur.ChannelType
	}
	in.ChannelType = strings.ToLower(strings.TrimSpace(in.ChannelType))
	if _, ok := supportedChannelTypes[in.ChannelType]; !ok {
		return nil, errors.New("不支持的通知渠道类型")
	}
	if in.Headers == nil {
		in.Headers = cur.Headers
	}
	webhookURL := strings.TrimSpace(in.WebhookURL)
	switch in.ChannelType {
	case "email":
		sc, summaryURL, sErr := extractSMTPConfig(in.Headers, in.Secret)
		if sErr != nil {
			return nil, sErr
		}
		if sErr := s.validateSMTPHost(sc.Host, in.Headers["allow_lan"] == "true"); sErr != nil {
			return nil, sErr
		}
		webhookURL = summaryURL
	case "bark", "telegram", "ntfy", "gotify":
		summaryURL, normSecret, pErr := s.validateAndNormalizeProvider(in.ChannelType, in.Headers, in.Secret, cur.SecretEncrypted != "")
		if pErr != nil {
			return nil, pErr
		}
		webhookURL = summaryURL
		in.Secret = normSecret
	default:
		if webhookURL == "" || strings.Contains(webhookURL, "****") {
			webhookURL = cur.WebhookURL
		}
		if err := s.validateURLWithLANOption(webhookURL, in.Headers["allow_lan"] == "true"); err != nil {
			return nil, err
		}
	}
	encSecret := cur.SecretEncrypted
	if strings.TrimSpace(in.Secret) != "" {
		encSecret, err = s.keyBox.Encrypt(strings.TrimSpace(in.Secret))
		if err != nil {
			return nil, err
		}
	}
	headersJSON, _ := json.Marshal(in.Headers)
	now := time.Now().UTC()

	s.store.WriteMu.Lock()
	_, err = s.store.WriteDB.Exec(`
UPDATE notification_channels SET name=?, channel_type=?, webhook_url=?, secret_encrypted=?, headers_json=?, template=?, enabled=?, cooldown_seconds=?, updated_at=?
WHERE id=?`,
		in.Name, strings.ToLower(in.ChannelType), webhookURL, encSecret, string(headersJSON), in.Template,
		boolInt(in.Enabled), in.CooldownSeconds, now, id)
	if err == nil && in.Rules != nil {
		s.replaceRulesLocked(id, in.Rules, now)
	}
	s.store.WriteMu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.GetChannel(id)
}

func (s *Service) replaceRulesLocked(channelID int64, rules []model.NotificationRule, now time.Time) {
	_, _ = s.store.WriteDB.Exec(`DELETE FROM notification_rules WHERE channel_id = ?`, channelID)
	if len(rules) == 0 {
		// Create a default rule subscribing to MEDIUM+ alerts if caller provided none
		_, _ = s.store.WriteDB.Exec(`
INSERT INTO notification_rules(channel_id, name, min_alert_level, enabled, created_at, updated_at)
VALUES (?, '默认中危及以上告警推送', 'MEDIUM', 1, ?, ?)`, channelID, now, now)
		return
	}
	for _, r := range rules {
		if r.Name == "" {
			r.Name = "通知过滤规则"
		}
		if r.MinAlertLevel == "" {
			r.MinAlertLevel = model.LevelMedium
		}
		etJSON, _ := json.Marshal(r.EventTypes)
		pJSON, _ := json.Marshal(r.Ports)
		svcJSON, _ := json.Marshal(r.Services)
		ridJSON, _ := json.Marshal(r.RuleIDs)
		ipJSON, _ := json.Marshal(r.SourceIPs)
		rlJSON, _ := json.Marshal(r.RiskLevels)
		_, _ = s.store.WriteDB.Exec(`
INSERT INTO notification_rules(channel_id, name, min_alert_level, event_types_json, ports_json, services_json, rule_ids_json, source_ips_json, min_risk_score, risk_levels_json, enabled, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			channelID, r.Name, strings.ToUpper(r.MinAlertLevel), string(etJSON), string(pJSON), string(svcJSON),
			string(ridJSON), string(ipJSON), r.MinRiskScore, string(rlJSON), boolInt(r.Enabled), now, now)
	}
}

func (s *Service) DeleteChannel(id int64) error {
	s.store.WriteMu.Lock()
	_, err := s.store.WriteDB.Exec(`DELETE FROM notification_channels WHERE id = ?`, id)
	s.store.WriteMu.Unlock()
	return err
}

func (s *Service) getChannelInternal(id int64) (*model.NotificationChannel, error) {
	var ch model.NotificationChannel
	var hStr string
	var en int
	err := s.store.ReadDB.QueryRow(`
SELECT id, name, channel_type, webhook_url, secret_encrypted, headers_json, template, enabled, cooldown_seconds, created_at, updated_at
FROM notification_channels WHERE id = ?`, id).Scan(
		&ch.ID, &ch.Name, &ch.ChannelType, &ch.WebhookURL, &ch.SecretEncrypted, &hStr,
		&ch.Template, &en, &ch.CooldownSeconds, &ch.CreatedAt, &ch.UpdatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(hStr), &ch.Headers)
	if ch.Headers == nil {
		ch.Headers = map[string]string{}
	}
	ch.Enabled = en == 1
	ch.HasSecret = ch.SecretEncrypted != ""
	switch ch.ChannelType {
	case "email", "bark", "telegram", "ntfy", "gotify":
		ch.MaskedURL = ch.WebhookURL
	default:
		ch.MaskedURL = crypto.MaskURL(ch.WebhookURL)
	}
	ch.Rules = s.loadRules(ch.ID)
	return &ch, nil
}

func (s *Service) GetChannel(id int64) (*model.NotificationChannel, error) {
	ch, err := s.getChannelInternal(id)
	if err != nil {
		return nil, err
	}
	// Redact raw URL in public response, expose masked_url
	ch.WebhookURL = ch.MaskedURL
	return ch, nil
}

func (s *Service) ListChannels() ([]model.NotificationChannel, error) {
	rows, err := s.store.ReadDB.Query(`
SELECT id, name, channel_type, webhook_url, secret_encrypted, headers_json, template, enabled, cooldown_seconds, created_at, updated_at
FROM notification_channels ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.NotificationChannel, 0)
	for rows.Next() {
		var ch model.NotificationChannel
		var hStr string
		var en int
		if err := rows.Scan(
			&ch.ID, &ch.Name, &ch.ChannelType, &ch.WebhookURL, &ch.SecretEncrypted, &hStr,
			&ch.Template, &en, &ch.CooldownSeconds, &ch.CreatedAt, &ch.UpdatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(hStr), &ch.Headers)
		if ch.Headers == nil {
			ch.Headers = map[string]string{}
		}
		ch.Enabled = en == 1
		ch.HasSecret = ch.SecretEncrypted != ""
		switch ch.ChannelType {
		case "email", "bark", "telegram", "ntfy", "gotify":
			ch.MaskedURL = ch.WebhookURL
		default:
			ch.MaskedURL = crypto.MaskURL(ch.WebhookURL)
		}
		ch.WebhookURL = ch.MaskedURL
		ch.Rules = s.loadRules(ch.ID)
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (s *Service) loadRules(channelID int64) []model.NotificationRule {
	rows, err := s.store.ReadDB.Query(`
SELECT id, channel_id, name, min_alert_level, event_types_json, ports_json, services_json, rule_ids_json, source_ips_json, min_risk_score, risk_levels_json, enabled, created_at, updated_at
FROM notification_rules WHERE channel_id = ? ORDER BY id ASC`, channelID)
	if err != nil {
		return []model.NotificationRule{}
	}
	defer rows.Close()
	out := make([]model.NotificationRule, 0)
	for rows.Next() {
		var r model.NotificationRule
		var et, p, sv, rid, ips, rl string
		var en int
		if rows.Scan(&r.ID, &r.ChannelID, &r.Name, &r.MinAlertLevel, &et, &p, &sv, &rid, &ips, &r.MinRiskScore, &rl, &en, &r.CreatedAt, &r.UpdatedAt) == nil {
			_ = json.Unmarshal([]byte(et), &r.EventTypes)
			_ = json.Unmarshal([]byte(p), &r.Ports)
			_ = json.Unmarshal([]byte(sv), &r.Services)
			_ = json.Unmarshal([]byte(rid), &r.RuleIDs)
			_ = json.Unmarshal([]byte(ips), &r.SourceIPs)
			_ = json.Unmarshal([]byte(rl), &r.RiskLevels)
			r.Enabled = en == 1
			out = append(out, r)
		}
	}
	return out
}

// EnqueueAlert matches enabled channels & rules asynchronously and queues notification jobs without blocking callers.
func (s *Service) EnqueueAlert(a *model.Alert) {
	if a == nil {
		return
	}
	rows, err := s.store.ReadDB.Query(`SELECT id FROM notification_channels WHERE enabled = 1`)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	_ = rows.Close()

	var ipRiskLevel string
	var ipRiskScore float64
	_ = s.store.ReadDB.QueryRow(`SELECT current_risk_score, risk_level FROM ip_profiles WHERE source_ip = ?`, a.SourceIP).
		Scan(&ipRiskScore, &ipRiskLevel)
	if ipRiskScore > a.RiskScore {
		a.RiskScore = ipRiskScore
	}

	now := time.Now().UTC()
	for _, cid := range ids {
		ch, err := s.getChannelInternal(cid)
		if err != nil || !ch.Enabled {
			continue
		}
		if !channelMatchesAlert(ch, a, ipRiskLevel) {
			continue
		}

		// Suppress duplicate notifications within channel cooldown
		cdKey := fmt.Sprintf("%d|%s", ch.ID, a.Fingerprint)
		s.cdMu.Lock()
		until := s.cooldowns[cdKey]
		if !until.IsZero() && now.Before(until) {
			s.cdMu.Unlock()
			continue
		}
		if ch.CooldownSeconds > 0 {
			s.cooldowns[cdKey] = now.Add(time.Duration(ch.CooldownSeconds) * time.Second)
		}
		s.cdMu.Unlock()

		maxRetries := s.cfg.Security.WebhookMaxRetries
		if maxRetries <= 0 {
			maxRetries = 3
		}
		s.store.WriteMu.Lock()
		res, err := s.store.WriteDB.Exec(`
INSERT INTO notification_logs(channel_id, channel_name, channel_type, alert_id, title, payload_summary, status, max_retries, created_at)
VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
			ch.ID, ch.Name, ch.ChannelType, a.ID, a.Title, a.Summary, maxRetries, now)
		s.store.WriteMu.Unlock()
		if err != nil {
			continue
		}
		logID, _ := res.LastInsertId()

		select {
		case s.queue <- job{logID: logID, channel: *ch, alert: a}:
		default:
			slog.Warn("notification queue full, will be picked up by retry worker", "log_id", logID)
		}
	}
}

func channelMatchesAlert(ch *model.NotificationChannel, a *model.Alert, riskLevel string) bool {
	if len(ch.Rules) == 0 {
		return levelOrder[a.AlertLevel] >= levelOrder[model.LevelMedium]
	}
	for _, r := range ch.Rules {
		if !r.Enabled {
			continue
		}
		if levelOrder[a.AlertLevel] < levelOrder[r.MinAlertLevel] {
			continue
		}
		if r.MinRiskScore > 0 && a.RiskScore < r.MinRiskScore {
			continue
		}
		if len(r.EventTypes) > 0 && !slices.Contains(r.EventTypes, a.EventType) {
			continue
		}
		if len(r.SourceIPs) > 0 && !slices.Contains(r.SourceIPs, a.SourceIP) {
			continue
		}
		if len(r.RuleIDs) > 0 && !slices.Contains(r.RuleIDs, a.RuleID) {
			continue
		}
		if len(r.RiskLevels) > 0 && riskLevel != "" && !slices.Contains(r.RiskLevels, riskLevel) {
			continue
		}
		if len(r.Ports) > 0 {
			portHit := slices.Contains(r.Ports, a.DestinationPort)
			for _, p := range a.Ports {
				if slices.Contains(r.Ports, p) {
					portHit = true
				}
			}
			if !portHit {
				continue
			}
		}
		if len(r.Services) > 0 {
			svcHit := false
			for _, sv := range a.Services {
				if slices.Contains(r.Services, sv) {
					svcHit = true
				}
			}
			if !svcHit {
				continue
			}
		}
		return true
	}
	return false
}

func (s *Service) SendTest(channelID int64) (*model.NotificationLog, error) {
	ch, err := s.getChannelInternal(channelID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	sample := &model.Alert{
		ID:              0,
		AlertUID:        "test-alert",
		Title:           "Cobweb 蛛网告警渠道连通性测试",
		AlertLevel:      model.LevelHigh,
		EventType:       model.EventMultiPortScan,
		SourceIP:        "10.10.99.88",
		DestinationIP:   "10.10.1.10",
		DestinationPort: 22,
		Ports:           []int{22, 445, 3389, 6379},
		Services:        []string{"SSH", "SMB", "RDP", "Redis"},
		EventCount:      4,
		RiskScore:       55.0,
		Summary:         "这是一条来自 Cobweb 蛛网管理后台的主动测试通知，用于验证钉钉/飞书/Webhook 连通性与加签配置。",
		LastSeen:        now,
	}
	s.store.WriteMu.Lock()
	res, err := s.store.WriteDB.Exec(`
INSERT INTO notification_logs(channel_id, channel_name, channel_type, alert_id, title, payload_summary, status, max_retries, created_at)
VALUES (?, ?, ?, 0, ?, ?, 'pending', 1, ?)`,
		ch.ID, ch.Name, ch.ChannelType, sample.Title, sample.Summary, now)
	s.store.WriteMu.Unlock()
	if err != nil {
		return nil, err
	}
	logID, _ := res.LastInsertId()
	s.deliver(job{logID: logID, channel: *ch, alert: sample})
	return s.GetLog(logID)
}

func (s *Service) RetryLog(logID int64) (*model.NotificationLog, error) {
	nl, err := s.GetLog(logID)
	if err != nil {
		return nil, err
	}
	ch, err := s.getChannelInternal(nl.ChannelID)
	if err != nil {
		return nil, err
	}
	al := &model.Alert{
		ID:         nl.AlertID,
		Title:      nl.Title,
		AlertLevel: model.LevelHigh,
		EventType:  model.EventSuspiciousBehavior,
		SourceIP:   "0.0.0.0",
		EventCount: 1,
		Summary:    nl.PayloadSummary,
		LastSeen:   time.Now().UTC(),
	}
	if nl.AlertID > 0 {
		_ = s.store.ReadDB.QueryRow(`SELECT title, alert_level, event_type, source_ip, destination_ip, destination_port, event_count, risk_score, summary, last_seen FROM alerts WHERE id = ?`, nl.AlertID).
			Scan(&al.Title, &al.AlertLevel, &al.EventType, &al.SourceIP, &al.DestinationIP, &al.DestinationPort, &al.EventCount, &al.RiskScore, &al.Summary, &al.LastSeen)
	}
	s.deliver(job{logID: nl.ID, channel: *ch, alert: al})
	return s.GetLog(nl.ID)
}

func (s *Service) workerLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-s.queue:
			s.deliver(j)
		}
	}
}

func (s *Service) retryLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rows, err := s.store.ReadDB.Query(`
SELECT id, channel_id, alert_id, title, payload_summary FROM notification_logs
WHERE status = 'retrying' AND next_retry_at <= ? LIMIT 20`, time.Now().UTC())
			if err != nil {
				continue
			}
			type rItem struct {
				id, chID, alertID int64
				title, summary    string
			}
			var list []rItem
			for rows.Next() {
				var it rItem
				if rows.Scan(&it.id, &it.chID, &it.alertID, &it.title, &it.summary) == nil {
					list = append(list, it)
				}
			}
			_ = rows.Close()
			for _, it := range list {
				_, _ = s.RetryLog(it.id)
			}
		}
	}
}

func (s *Service) deliver(j job) {
	_, kv, _ := s.store.GetSettings()
	sysName := s.cfg.Server.SystemName
	if kv["system_name"] != "" {
		sysName = kv["system_name"]
	}

	var srcPort int
	if j.alert.ID > 0 {
		_ = s.store.ReadDB.QueryRow(`
SELECT e.source_port FROM events e JOIN alert_event_relations r ON r.event_id = e.event_id WHERE r.alert_id = ? LIMIT 1`, j.alert.ID).Scan(&srcPort)
	}
	riskLevel := "LOW"
	switch {
	case j.alert.RiskScore >= 70:
		riskLevel = "CRITICAL"
	case j.alert.RiskScore >= 40:
		riskLevel = "HIGH"
	case j.alert.RiskScore >= 20:
		riskLevel = "MEDIUM"
	}

	scheme := "http"
	if s.cfg.Server.TLSEnabled || kv["web_https_enabled"] == "true" {
		scheme = "https"
	}
	detailLink := fmt.Sprintf("%s://%s:%d/#/alerts?id=%d", scheme, s.cfg.Server.BindIP, s.cfg.Server.Port, j.alert.ID)
	svcStr := strings.Join(j.alert.Services, ",")
	if svcStr == "" {
		svcStr = "TCP"
	}

	secret, _ := s.keyBox.Decrypt(j.channel.SecretEncrypted)
	if j.channel.ChannelType == "email" {
		sc, _, err := extractSMTPConfig(j.channel.Headers, secret)
		if err != nil {
			s.recordFailure(j.logID, 0, "", err.Error())
			return
		}
		if err := s.deliverEmail(sc, j.channel.Headers["allow_lan"] == "true", sysName, j.alert, srcPort, svcStr, riskLevel, detailLink); err != nil {
			s.recordFailure(j.logID, 0, "", err.Error())
			return
		}
		now := time.Now().UTC()
		s.store.WriteMu.Lock()
		_, _ = s.store.WriteDB.Exec(`
UPDATE notification_logs SET status='success', http_status=250, response_summary='250 OK (SMTP 邮件已投递)', error_message='', sent_at=?, next_retry_at=NULL WHERE id=?`,
			now, j.logID)
		s.store.WriteMu.Unlock()
		return
	}

	var (
		bodyBytes    []byte
		extraHeaders map[string]string
		finalURL     string
		buildErr     error
	)
	switch j.channel.ChannelType {
	case "bark", "telegram", "ntfy", "gotify":
		bodyBytes, extraHeaders, finalURL, buildErr = buildProviderPayload(&j.channel, secret, sysName, j.alert, srcPort, svcStr, riskLevel, detailLink)
	default:
		bodyBytes, extraHeaders, finalURL, buildErr = buildChannelPayload(j.channel.ChannelType, j.channel.WebhookURL, secret, sysName, j.alert, srcPort, svcStr, riskLevel, detailLink)
	}
	if buildErr != nil {
		s.recordFailure(j.logID, 0, "", buildErr.Error())
		return
	}

	req, err := http.NewRequest(http.MethodPost, finalURL, bytes.NewReader(bodyBytes))
	if err != nil {
		s.recordFailure(j.logID, 0, "", err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "Cobweb-Notifier/1.1")
	for k, v := range j.channel.Headers {
		if !isInternalConfigHeader(k) {
			req.Header.Set(k, v)
		}
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := s.httpClientForChannel(j.channel.Headers).Do(req)
	if err != nil {
		s.recordFailure(j.logID, 0, "", err.Error())
		return
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	respSummary := strings.TrimSpace(string(respBytes))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.recordFailure(j.logID, resp.StatusCode, respSummary, fmt.Sprintf("HTTP status %d", resp.StatusCode))
		return
	}

	now := time.Now().UTC()
	s.store.WriteMu.Lock()
	_, _ = s.store.WriteDB.Exec(`
UPDATE notification_logs SET status='success', http_status=?, response_summary=?, error_message='', sent_at=?, next_retry_at=NULL WHERE id=?`,
		resp.StatusCode, respSummary, now, j.logID)
	s.store.WriteMu.Unlock()
}

func (s *Service) recordFailure(logID int64, httpStatus int, respSummary, errMsg string) {
	var retryCount, maxRetries int
	_ = s.store.ReadDB.QueryRow(`SELECT retry_count, max_retries FROM notification_logs WHERE id = ?`, logID).Scan(&retryCount, &maxRetries)
	retryCount++
	status := "failed"
	var nextRetry any = nil
	if retryCount < maxRetries {
		status = "retrying"
		backoff := time.Duration(1<<retryCount) * 5 * time.Second
		nextRetry = time.Now().UTC().Add(backoff)
	}
	s.store.WriteMu.Lock()
	_, _ = s.store.WriteDB.Exec(`
UPDATE notification_logs SET status=?, http_status=?, response_summary=?, error_message=?, retry_count=?, next_retry_at=? WHERE id=?`,
		status, httpStatus, respSummary, errMsg, retryCount, nextRetry, logID)
	s.store.WriteMu.Unlock()
}

func buildChannelPayload(chType, rawURL, secret, sysName string, a *model.Alert, srcPort int, svcStr, riskLevel, detailLink string) ([]byte, map[string]string, string, error) {
	tsStr := a.LastSeen.Format("2006-01-02 15:04:05 UTC")
	mdText := fmt.Sprintf(
		"### [%s] %s\n- **告警等级**: %s\n- **事件类型**: %s\n- **来源地址**: %s:%d\n- **目标地址**: %s:%d (%s)\n- **事件数量**: %d\n- **风险评分**: %.2f (%s)\n- **告警时间**: %s\n- **行为摘要**: %s\n- **详情链接**: %s",
		sysName, a.Title, a.AlertLevel, a.EventType, a.SourceIP, srcPort,
		a.DestinationIP, a.DestinationPort, svcStr, a.EventCount, a.RiskScore, riskLevel, tsStr, a.Summary, detailLink,
	)

	headers := map[string]string{}
	finalURL := rawURL

	switch chType {
	case "dingtalk":
		if secret != "" {
			tsMilli := time.Now().UnixMilli()
			signStr := fmt.Sprintf("%d\n%s", tsMilli, secret)
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(signStr))
			sign := url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
			sep := "?"
			if strings.Contains(rawURL, "?") {
				sep = "&"
			}
			finalURL = fmt.Sprintf("%s%stimestamp=%d&sign=%s", rawURL, sep, tsMilli, sign)
		}
		payload := map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": fmt.Sprintf("[%s] %s", a.AlertLevel, a.Title),
				"text":  mdText,
			},
		}
		b, err := json.Marshal(payload)
		return b, headers, finalURL, err

	case "feishu":
		payload := map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"title":    map[string]string{"tag": "plain_text", "content": fmt.Sprintf("[%s] %s - %s", sysName, a.AlertLevel, a.Title)},
					"template": "red",
				},
				"elements": []any{
					map[string]any{"tag": "markdown", "content": mdText},
				},
			},
		}
		if secret != "" {
			tsSec := strconv.FormatInt(time.Now().Unix(), 10)
			stringToSign := tsSec + "\n" + secret
			mac := hmac.New(sha256.New, []byte(stringToSign))
			payload["timestamp"] = tsSec
			payload["sign"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
		}
		b, err := json.Marshal(payload)
		return b, headers, finalURL, err

	default:
		payload := map[string]any{
			"system_name":      sysName,
			"alert_id":         a.ID,
			"alert_title":      a.Title,
			"alert_level":      a.AlertLevel,
			"event_type":       a.EventType,
			"source_ip":        a.SourceIP,
			"source_port":      srcPort,
			"destination_ip":   a.DestinationIP,
			"destination_port": a.DestinationPort,
			"service":          svcStr,
			"timestamp":        a.LastSeen.Format(time.RFC3339),
			"event_count":      a.EventCount,
			"risk_score":       a.RiskScore,
			"risk_level":       riskLevel,
			"summary":          a.Summary,
			"detail_url":       detailLink,
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, "", err
		}
		if secret != "" {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write(b)
			sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
			headers["X-Cobweb-Signature"] = sig
			headers["X-NetTrap-Signature"] = sig
		}
		return b, headers, finalURL, nil
	}
}

func (s *Service) GetLog(id int64) (*model.NotificationLog, error) {
	var l model.NotificationLog
	var nr, st sql.NullTime
	err := s.store.ReadDB.QueryRow(`
SELECT id, channel_id, channel_name, channel_type, alert_id, title, payload_summary, status,
       http_status, response_summary, error_message, retry_count, max_retries, next_retry_at, sent_at, created_at
FROM notification_logs WHERE id = ?`, id).Scan(
		&l.ID, &l.ChannelID, &l.ChannelName, &l.ChannelType, &l.AlertID, &l.Title, &l.PayloadSummary,
		&l.Status, &l.HTTPStatus, &l.ResponseSummary, &l.ErrorMessage, &l.RetryCount, &l.MaxRetries,
		&nr, &st, &l.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if nr.Valid {
		t := nr.Time
		l.NextRetryAt = &t
	}
	if st.Valid {
		t := st.Time
		l.SentAt = &t
	}
	return &l, nil
}

func (s *Service) ListLogs(page, pageSize int, status string) ([]model.NotificationLog, int64, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 200 {
		pageSize = 20
	}
	where := "1=1"
	var args []any
	if status != "" {
		where = "status = ?"
		args = append(args, status)
	}
	var total int64
	if err := s.store.ReadDB.QueryRow("SELECT COUNT(1) FROM notification_logs WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	qArgs := append([]any{}, args...)
	qArgs = append(qArgs, pageSize, (page-1)*pageSize)
	rows, err := s.store.ReadDB.Query(`
SELECT id, channel_id, channel_name, channel_type, alert_id, title, payload_summary, status,
       http_status, response_summary, error_message, retry_count, max_retries, next_retry_at, sent_at, created_at
FROM notification_logs WHERE `+where+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]model.NotificationLog, 0)
	for rows.Next() {
		var l model.NotificationLog
		var nr, st sql.NullTime
		if err := rows.Scan(
			&l.ID, &l.ChannelID, &l.ChannelName, &l.ChannelType, &l.AlertID, &l.Title, &l.PayloadSummary,
			&l.Status, &l.HTTPStatus, &l.ResponseSummary, &l.ErrorMessage, &l.RetryCount, &l.MaxRetries,
			&nr, &st, &l.CreatedAt,
		); err != nil {
			return nil, 0, err
		}
		if nr.Valid {
			t := nr.Time
			l.NextRetryAt = &t
		}
		if st.Valid {
			t := st.Time
			l.SentAt = &t
		}
		out = append(out, l)
	}
	return out, total, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
