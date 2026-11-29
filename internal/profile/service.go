package profile

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"nettrap/internal/detector"
	"nettrap/internal/model"
	"nettrap/internal/storage"
	"nettrap/internal/ws"
)

type uriTracker struct {
	uris map[string]struct{}
}

type Service struct {
	store *storage.Store
	wsHub *ws.Hub

	mu     sync.Mutex
	uriMap map[string]*uriTracker
}

func NewService(store *storage.Store, wsHub *ws.Hub) *Service {
	return &Service{
		store:  store,
		wsHub:  wsHub,
		uriMap: make(map[string]*uriTracker),
	}
}

func (s *Service) trackDistinctURI(ip, uri string) int {
	if uri == "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if t, ok := s.uriMap[ip]; ok {
			return len(t.uris)
		}
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.uriMap) > 4096 {
		for k := range s.uriMap {
			delete(s.uriMap, k)
			if len(s.uriMap) <= 2048 {
				break
			}
		}
	}
	t, ok := s.uriMap[ip]
	if !ok {
		t = &uriTracker{uris: make(map[string]struct{})}
		s.uriMap[ip] = t
	}
	if len(t.uris) < 1024 {
		t.uris[uri] = struct{}{}
	}
	return len(t.uris)
}

func (s *Service) OnEvent(ev *model.Event) {
	if ev == nil || ev.SourceIP == "" {
		return
	}
	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}

	uriCnt := s.trackDistinctURI(ev.SourceIP, ev.RequestURI)

	p, err := s.Get(ev.SourceIP)
	isNew := false
	if err != nil {
		isNew = true
		p = &model.IPProfile{
			SourceIP:           ev.SourceIP,
			ProbeIDs:           []string{},
			FirstSeen:          now,
			LastSeen:           now,
			DistinctPorts:      []int{},
			DistinctServices:   []string{},
			DistinctEventTypes: map[string]int64{},
			ScoreBreakdown:     map[string]float64{},
			RiskLevel:          model.RiskLow,
			LastDecayAt:        now,
		}
	}

	if now.Before(p.FirstSeen) {
		p.FirstSeen = now
	}
	if now.After(p.LastSeen) {
		p.LastSeen = now
	}
	if ev.ProbeID != "" {
		p.ProbeIDs = appendUniqueStr(p.ProbeIDs, ev.ProbeID)
	}
	p.TotalEvents++
	p.ConnectionCount++
	if ev.AuthAttempts > 0 {
		p.AuthenticationAttemptCount += int64(ev.AuthAttempts)
	}
	if ev.EventType == model.EventProtocolAnomaly {
		p.AnomalyCount++
	}
	if strings.Contains(ev.EventType, "Scan") {
		p.ScanCount++
	}
	if uriCnt > p.DistinctURIsCount {
		p.DistinctURIsCount = uriCnt
	}

	p.DistinctPorts = appendUniqueInt(p.DistinctPorts, ev.DestinationPort)
	p.DistinctPortsCount = len(p.DistinctPorts)
	p.DistinctServices = appendUniqueStr(p.DistinctServices, ev.ServiceName)
	p.DistinctServicesCount = len(p.DistinctServices)
	if p.DistinctEventTypes == nil {
		p.DistinctEventTypes = map[string]int64{}
	}
	p.DistinctEventTypes[ev.EventType]++
	p.LastEventID = ev.EventID
	p.LastEventSummary = ev.RequestSummary
	p.UpdatedAt = time.Now().UTC()

	_ = s.saveProfile(p, isNew)
	s.applyAutoTags(p, ev, nil)

	if s.wsHub != nil {
		if updated, err := s.Get(ev.SourceIP); err == nil {
			s.wsHub.Broadcast(ws.TopicIPProfiles, updated)
		}
	}
}

func (s *Service) OnBehavior(be *model.BehaviorEvent, rule *model.DetectionRule) {
	if be == nil || be.SourceIP == "" {
		return
	}
	p, err := s.Get(be.SourceIP)
	if err != nil {
		return
	}
	p.ScanCount++
	if be.ProbeID != "" {
		p.ProbeIDs = appendUniqueStr(p.ProbeIDs, be.ProbeID)
	}
	for _, port := range be.Ports {
		p.DistinctPorts = appendUniqueInt(p.DistinctPorts, port)
	}
	p.DistinctPortsCount = len(p.DistinctPorts)
	for _, svc := range be.Services {
		p.DistinctServices = appendUniqueStr(p.DistinctServices, svc)
	}
	p.DistinctServicesCount = len(p.DistinctServices)
	p.UpdatedAt = time.Now().UTC()
	_ = s.saveProfile(p, false)
	s.applyAutoTags(p, nil, be)
}

var _ detector.BehaviorHook = (*Service)(nil).OnBehavior

func (s *Service) saveProfile(p *model.IPProfile, isNew bool) error {
	probeIDsJSON, _ := json.Marshal(p.ProbeIDs)
	portsJSON, _ := json.Marshal(p.DistinctPorts)
	svcsJSON, _ := json.Marshal(p.DistinctServices)
	typesJSON, _ := json.Marshal(p.DistinctEventTypes)
	breakdownJSON, _ := json.Marshal(p.ScoreBreakdown)

	s.store.WriteMu.Lock()
	defer s.store.WriteMu.Unlock()

	_, err := s.store.WriteDB.Exec(`
INSERT INTO ip_profiles(
    source_ip, probe_ids_json, first_seen, last_seen, total_events, total_alerts,
    distinct_ports_count, distinct_ports_json, distinct_services_count, distinct_services_json,
    distinct_event_types_json, distinct_uris_count, connection_count, scan_count,
    authentication_attempt_count, anomaly_count, current_risk_score, raw_score_breakdown_json,
    max_risk_score, risk_level, last_decay_at, last_event_id, last_event_summary, last_alert_id, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source_ip) DO UPDATE SET
    probe_ids_json = excluded.probe_ids_json,
    first_seen = CASE WHEN excluded.first_seen < ip_profiles.first_seen THEN excluded.first_seen ELSE ip_profiles.first_seen END,
    last_seen = CASE WHEN excluded.last_seen > ip_profiles.last_seen THEN excluded.last_seen ELSE ip_profiles.last_seen END,
    total_events = excluded.total_events,
    distinct_ports_count = excluded.distinct_ports_count,
    distinct_ports_json = excluded.distinct_ports_json,
    distinct_services_count = excluded.distinct_services_count,
    distinct_services_json = excluded.distinct_services_json,
    distinct_event_types_json = excluded.distinct_event_types_json,
    distinct_uris_count = excluded.distinct_uris_count,
    connection_count = excluded.connection_count,
    scan_count = excluded.scan_count,
    authentication_attempt_count = excluded.authentication_attempt_count,
    anomaly_count = excluded.anomaly_count,
    last_event_id = CASE WHEN excluded.last_event_id != '' THEN excluded.last_event_id ELSE ip_profiles.last_event_id END,
    last_event_summary = CASE WHEN excluded.last_event_summary != '' THEN excluded.last_event_summary ELSE ip_profiles.last_event_summary END,
    updated_at = excluded.updated_at`,
		p.SourceIP, string(probeIDsJSON), p.FirstSeen.UTC(), p.LastSeen.UTC(), p.TotalEvents, p.TotalAlerts,
		p.DistinctPortsCount, string(portsJSON), p.DistinctServicesCount, string(svcsJSON),
		string(typesJSON), p.DistinctURIsCount, p.ConnectionCount, p.ScanCount,
		p.AuthenticationAttemptCount, p.AnomalyCount, p.CurrentRiskScore, string(breakdownJSON),
		p.MaxRiskScore, p.RiskLevel, p.LastDecayAt.UTC(), p.LastEventID, p.LastEventSummary, p.LastAlertID, p.UpdatedAt.UTC(),
	)
	return err
}

func (s *Service) applyAutoTags(p *model.IPProfile, ev *model.Event, be *model.BehaviorEvent) {
	var autoTags []struct{ tag, reason string }

	if p.DistinctPortsCount >= 4 || (be != nil && be.EventType == model.EventMultiPortScan) {
		autoTags = append(autoTags, struct{ tag, reason string }{"Port Scanner", fmt.Sprintf("累计访问 %d 个不同端口", p.DistinctPortsCount)})
	}
	if p.DistinctServicesCount >= 3 {
		autoTags = append(autoTags, struct{ tag, reason string }{"Multi-Service", fmt.Sprintf("横向探测 %d 类不同服务", p.DistinctServicesCount)})
	}
	if len(p.ProbeIDs) >= 2 {
		autoTags = append(autoTags, struct{ tag, reason string }{"Cross-Probe Lateral", fmt.Sprintf("跨 %d 个探针节点横向扫描", len(p.ProbeIDs))})
	}
	if p.DistinctURIsCount >= 8 || (ev != nil && ev.EventType == model.EventWebPathScan) {
		autoTags = append(autoTags, struct{ tag, reason string }{"Web Scanner", "敏感路径枚举或多 URI 扫描"})
	}
	if ev != nil {
		switch {
		case ev.DestinationPort == 22 || strings.EqualFold(ev.Protocol, "SSH"):
			autoTags = append(autoTags, struct{ tag, reason string }{"SSH Probe", "探测 SSH 服务"})
		case ev.DestinationPort == 6379 || strings.EqualFold(ev.Protocol, "REDIS"):
			autoTags = append(autoTags, struct{ tag, reason string }{"Redis Probe", "探测 Redis 服务"})
		case ev.DestinationPort == 445 || strings.EqualFold(ev.Protocol, "SMB"):
			autoTags = append(autoTags, struct{ tag, reason string }{"SMB Probe", "探测 SMB 文件共享协议"})
		case ev.DestinationPort == 3389 || strings.EqualFold(ev.Protocol, "RDP"):
			autoTags = append(autoTags, struct{ tag, reason string }{"RDP Probe", "探测 RDP 远程桌面服务"})
		case ev.DestinationPort == 1433 || ev.DestinationPort == 3306 || ev.DestinationPort == 5432 || ev.DestinationPort == 1521 ||
			strings.EqualFold(ev.Protocol, "MSSQL") || strings.EqualFold(ev.Protocol, "MYSQL") ||
			strings.EqualFold(ev.Protocol, "POSTGRESQL") || strings.EqualFold(ev.Protocol, "ORACLE"):
			autoTags = append(autoTags, struct{ tag, reason string }{"Database Probe", fmt.Sprintf("探测 %s 数据库服务", strings.ToUpper(ev.Protocol))})
		}
	}
	if be != nil && be.EventType == model.EventHighFrequencyAccess {
		autoTags = append(autoTags, struct{ tag, reason string }{"High Frequency", be.BehaviorName})
	}
	if p.CurrentRiskScore >= 40 || p.AnomalyCount >= 2 || p.AuthenticationAttemptCount >= 3 ||
		(ev != nil && (ev.EventLevel == model.LevelHigh || ev.EventLevel == model.LevelCritical)) {
		autoTags = append(autoTags, struct{ tag, reason string }{"Suspicious", "高危探测、认证暴破或异常协议交互"})
	}

	if len(autoTags) == 0 {
		return
	}

	now := time.Now().UTC()
	s.store.WriteMu.Lock()
	for _, t := range autoTags {
		_, _ = s.store.WriteDB.Exec(`
INSERT OR IGNORE INTO ip_tags(source_ip, tag, source_type, reason, created_at)
VALUES (?, ?, 'auto', ?, ?)`, p.SourceIP, t.tag, t.reason, now)
	}
	s.store.WriteMu.Unlock()
}

func (s *Service) AddCustomTag(ip, tag, reason string) error {
	ip = strings.TrimSpace(ip)
	tag = strings.TrimSpace(tag)
	if ip == "" || tag == "" {
		return errors.New("IP 地址与标签名称不能为空")
	}
	if reason == "" {
		reason = "管理员手动标记"
	}
	s.store.WriteMu.Lock()
	_, err := s.store.WriteDB.Exec(`
INSERT INTO ip_tags(source_ip, tag, source_type, reason, created_at)
VALUES (?, ?, 'custom', ?, ?)
ON CONFLICT(source_ip, tag) DO UPDATE SET source_type='custom', reason=excluded.reason`,
		ip, tag, reason, time.Now().UTC())
	s.store.WriteMu.Unlock()
	return err
}

func (s *Service) RemoveTag(ip, tag string) error {
	s.store.WriteMu.Lock()
	_, err := s.store.WriteDB.Exec(`DELETE FROM ip_tags WHERE source_ip = ? AND tag = ?`, ip, tag)
	s.store.WriteMu.Unlock()
	return err
}

const profileCols = `
source_ip, probe_ids_json, first_seen, last_seen, total_events, total_alerts,
distinct_ports_count, distinct_ports_json, distinct_services_count, distinct_services_json,
distinct_event_types_json, distinct_uris_count, connection_count, scan_count,
authentication_attempt_count, anomaly_count, current_risk_score, raw_score_breakdown_json,
max_risk_score, risk_level, last_decay_at, last_event_id, last_event_summary, last_alert_id, updated_at`

func scanProfile(scanner interface{ Scan(dest ...any) error }) (*model.IPProfile, error) {
	var p model.IPProfile
	var probesStr, portsStr, svcsStr, typesStr, bdStr string
	err := scanner.Scan(
		&p.SourceIP, &probesStr, &p.FirstSeen, &p.LastSeen, &p.TotalEvents, &p.TotalAlerts,
		&p.DistinctPortsCount, &portsStr, &p.DistinctServicesCount, &svcsStr,
		&typesStr, &p.DistinctURIsCount, &p.ConnectionCount, &p.ScanCount,
		&p.AuthenticationAttemptCount, &p.AnomalyCount, &p.CurrentRiskScore, &bdStr,
		&p.MaxRiskScore, &p.RiskLevel, &p.LastDecayAt, &p.LastEventID, &p.LastEventSummary, &p.LastAlertID, &p.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(probesStr), &p.ProbeIDs)
	_ = json.Unmarshal([]byte(portsStr), &p.DistinctPorts)
	_ = json.Unmarshal([]byte(svcsStr), &p.DistinctServices)
	_ = json.Unmarshal([]byte(typesStr), &p.DistinctEventTypes)
	_ = json.Unmarshal([]byte(bdStr), &p.ScoreBreakdown)
	if p.ProbeIDs == nil {
		p.ProbeIDs = []string{}
	}
	if p.DistinctPorts == nil {
		p.DistinctPorts = []int{}
	}
	if p.DistinctServices == nil {
		p.DistinctServices = []string{}
	}
	if p.DistinctEventTypes == nil {
		p.DistinctEventTypes = map[string]int64{}
	}
	if p.ScoreBreakdown == nil {
		p.ScoreBreakdown = map[string]float64{}
	}
	p.BehaviorTags = []string{}
	return &p, nil
}

func (s *Service) loadTagsForIP(ip string) ([]string, []model.IPTag) {
	rows, err := s.store.ReadDB.Query(`SELECT id, source_ip, tag, source_type, reason, created_at FROM ip_tags WHERE source_ip = ? ORDER BY id ASC`, ip)
	if err != nil {
		return []string{}, []model.IPTag{}
	}
	defer rows.Close()
	names := make([]string, 0)
	details := make([]model.IPTag, 0)
	for rows.Next() {
		var t model.IPTag
		if err := rows.Scan(&t.ID, &t.SourceIP, &t.Tag, &t.SourceType, &t.Reason, &t.CreatedAt); err == nil {
			names = append(names, t.Tag)
			details = append(details, t)
		}
	}
	return names, details
}

func (s *Service) Get(ip string) (*model.IPProfile, error) {
	row := s.store.ReadDB.QueryRow("SELECT "+profileCols+" FROM ip_profiles WHERE source_ip = ?", strings.TrimSpace(ip))
	p, err := scanProfile(row)
	if err != nil {
		return nil, err
	}
	p.BehaviorTags, p.TagDetails = s.loadTagsForIP(p.SourceIP)
	return p, nil
}

type ListFilter struct {
	Page      int
	PageSize  int
	ProbeID   string
	Keyword   string
	RiskLevel string
	Tag       string
	SortBy    string
}

func (s *Service) List(f ListFilter) ([]*model.IPProfile, int64, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize < 1 || f.PageSize > 200 {
		f.PageSize = 20
	}
	where := []string{"1=1"}
	var args []any
	if strings.TrimSpace(f.ProbeID) != "" {
		where = append(where, "probe_ids_json LIKE ?")
		args = append(args, `%"`+strings.TrimSpace(f.ProbeID)+`"%`)
	}
	if f.Keyword != "" {
		kw := "%" + strings.TrimSpace(f.Keyword) + "%"
		where = append(where, "(source_ip LIKE ? OR last_event_summary LIKE ? OR distinct_services_json LIKE ?)")
		args = append(args, kw, kw, kw)
	}
	if f.RiskLevel != "" {
		where = append(where, "risk_level = ?")
		args = append(args, strings.ToUpper(strings.TrimSpace(f.RiskLevel)))
	}
	if f.Tag != "" {
		where = append(where, "EXISTS (SELECT 1 FROM ip_tags t WHERE t.source_ip = ip_profiles.source_ip AND t.tag = ?)")
		args = append(args, strings.TrimSpace(f.Tag))
	}
	clause := strings.Join(where, " AND ")

	var total int64
	if err := s.store.ReadDB.QueryRow("SELECT COUNT(1) FROM ip_profiles WHERE "+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	orderCol := "current_risk_score DESC, last_seen DESC"
	switch f.SortBy {
	case "last_seen":
		orderCol = "last_seen DESC"
	case "total_events":
		orderCol = "total_events DESC"
	case "distinct_ports":
		orderCol = "distinct_ports_count DESC"
	}

	qArgs := append([]any{}, args...)
	qArgs = append(qArgs, f.PageSize, (f.Page-1)*f.PageSize)
	rows, err := s.store.ReadDB.Query("SELECT "+profileCols+" FROM ip_profiles WHERE "+clause+" ORDER BY "+orderCol+" LIMIT ? OFFSET ?", qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	list := make([]*model.IPProfile, 0)
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, 0, err
		}
		p.BehaviorTags, _ = s.loadTagsForIP(p.SourceIP)
		list = append(list, p)
	}
	return list, total, rows.Err()
}

func (s *Service) GetWindowAggregation(ip string, start, end time.Time) (map[string]any, error) {
	var totalEvents, distinctPorts, distinctSvcs int64
	err := s.store.ReadDB.QueryRow(`
SELECT COUNT(1), COUNT(DISTINCT destination_port), COUNT(DISTINCT service_name)
FROM events WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?`,
		ip, start.UTC(), end.UTC()).Scan(&totalEvents, &distinctPorts, &distinctSvcs)
	if err != nil {
		return nil, err
	}

	typeRows, err := s.store.ReadDB.Query(`
SELECT event_type, COUNT(1) FROM events WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?
GROUP BY event_type ORDER BY COUNT(1) DESC`, ip, start.UTC(), end.UTC())
	eventTypeStats := make([]map[string]any, 0)
	if err == nil {
		defer typeRows.Close()
		for typeRows.Next() {
			var et string
			var cnt int64
			if err := typeRows.Scan(&et, &cnt); err == nil {
				eventTypeStats = append(eventTypeStats, map[string]any{"event_type": et, "count": cnt})
			}
		}
	}

	ruleRows, err := s.store.ReadDB.Query(`
SELECT detection_rule, COUNT(1) FROM events WHERE source_ip = ? AND detection_rule != '' AND timestamp >= ? AND timestamp <= ?
GROUP BY detection_rule ORDER BY COUNT(1) DESC`, ip, start.UTC(), end.UTC())
	matchedRules := make([]map[string]any, 0)
	if err == nil {
		defer ruleRows.Close()
		for ruleRows.Next() {
			var rn string
			var cnt int64
			if err := ruleRows.Scan(&rn, &cnt); err == nil {
				matchedRules = append(matchedRules, map[string]any{"rule_name": rn, "count": cnt})
			}
		}
	}

	return map[string]any{
		"start_time":        start,
		"end_time":          end,
		"total_events":      totalEvents,
		"distinct_ports":    distinctPorts,
		"distinct_services": distinctSvcs,
		"event_types":       eventTypeStats,
		"matched_rules":     matchedRules,
	}, nil
}

func (s *Service) GetPortStatsAndTrend(ip string) (map[string]any, error) {
	rows, err := s.store.ReadDB.Query(`
SELECT destination_port, service_name, COUNT(1) AS cnt, MAX(timestamp) AS last_ts
FROM events WHERE source_ip = ? GROUP BY destination_port, service_name ORDER BY cnt DESC`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ports := make([]map[string]any, 0)
	for rows.Next() {
		var port int
		var svc string
		var cnt int64
		var lastStr sql.NullString
		if err := rows.Scan(&port, &svc, &cnt, &lastStr); err == nil {
			ports = append(ports, map[string]any{
				"port": port, "service_name": svc, "count": cnt, "last_seen": lastStr.String,
			})
		}
	}

	trendRows, err := s.store.ReadDB.Query(`
SELECT strftime('%Y-%m-%d %H:00', timestamp) AS bucket, COUNT(1) AS cnt, COUNT(DISTINCT destination_port) AS dports
FROM events WHERE source_ip = ? GROUP BY bucket ORDER BY bucket ASC LIMIT 168`, ip)
	trend := make([]map[string]any, 0)
	if err == nil {
		defer trendRows.Close()
		for trendRows.Next() {
			var b string
			var cnt, dp int64
			if err := trendRows.Scan(&b, &cnt, &dp); err == nil {
				trend = append(trend, map[string]any{"time": b, "events": cnt, "distinct_ports": dp})
			}
		}
	}

	return map[string]any{
		"ports": ports,
		"trend": trend,
	}, nil
}

func (s *Service) GetServiceStats(ip string) ([]map[string]any, error) {
	rows, err := s.store.ReadDB.Query(`
SELECT service_name, protocol, COUNT(1) AS cnt
FROM events WHERE source_ip = ? GROUP BY service_name, protocol ORDER BY cnt DESC`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var svc, proto string
		var cnt int64
		if err := rows.Scan(&svc, &proto, &cnt); err == nil {
			out = append(out, map[string]any{"service_name": svc, "protocol": proto, "count": cnt})
		}
	}
	return out, nil
}

func appendUniqueInt(list []int, v int) []int {
	if v <= 0 {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	list = append(list, v)
	sort.Ints(list)
	return list
}

func appendUniqueStr(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	list = append(list, v)
	sort.Strings(list)
	return list
}
