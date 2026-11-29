package detector

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"nettrap/internal/alert"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

type BehaviorHook func(be *model.BehaviorEvent, rule *model.DetectionRule)

type obsItem struct {
	ts        time.Time
	eventID   string
	port      int
	service   string
	uri       string
	eventType string
	authCount int
	isAnomaly bool
	isWebScan bool
	isRedisDg bool
}

type portSourceObs struct {
	ts       time.Time
	sourceIP string
	eventID  string
	service  string
}

type Engine struct {
	store    *storage.Store
	alertMgr *alert.Manager

	rulesMu sync.RWMutex
	rules   []model.DetectionRule

	stateMu     sync.Mutex
	ipWindows   map[string][]obsItem
	portWindows map[int][]portSourceObs
	cooldowns   map[string]time.Time
	activeBehav map[string]string // key -> behavior_event_id
	opCount     int

	hooksMu sync.RWMutex
	hooks   []BehaviorHook
}

func NewEngine(store *storage.Store, alertMgr *alert.Manager) (*Engine, error) {
	e := &Engine{
		store:       store,
		alertMgr:    alertMgr,
		ipWindows:   make(map[string][]obsItem),
		portWindows: make(map[int][]portSourceObs),
		cooldowns:   make(map[string]time.Time),
		activeBehav: make(map[string]string),
	}
	if err := e.ReloadRules(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Engine) RegisterBehaviorHook(h BehaviorHook) {
	e.hooksMu.Lock()
	defer e.hooksMu.Unlock()
	e.hooks = append(e.hooks, h)
}

func (e *Engine) ReloadRules() error {
	list, err := e.ListRules()
	if err != nil {
		return err
	}
	e.rulesMu.Lock()
	e.rules = list
	e.rulesMu.Unlock()
	return nil
}

func (e *Engine) ListRules() ([]model.DetectionRule, error) {
	rows, err := e.store.ReadDB.Query(`
SELECT id, code, name, description, rule_type, window_seconds, threshold, condition_json,
       event_level, risk_score, generate_alert, aggregate_enabled, cooldown_seconds, enabled, is_builtin, created_at, updated_at
FROM detection_rules ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.DetectionRule, 0)
	for rows.Next() {
		var r model.DetectionRule
		var condStr string
		var genAlert, agg, en, builtin int
		if err := rows.Scan(
			&r.ID, &r.Code, &r.Name, &r.Description, &r.RuleType, &r.WindowSeconds, &r.Threshold, &condStr,
			&r.EventLevel, &r.RiskScore, &genAlert, &agg, &r.CooldownSeconds, &en, &builtin, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(condStr), &r.Condition)
		if r.Condition == nil {
			r.Condition = map[string]any{}
		}
		r.GenerateAlert = genAlert == 1
		r.AggregateEnabled = agg == 1
		r.Enabled = en == 1
		r.IsBuiltin = builtin == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (e *Engine) CreateRule(in model.DetectionRule) (*model.DetectionRule, error) {
	if strings.TrimSpace(in.Name) == "" {
		return nil, errors.New("规则名称不能为空")
	}
	if in.Code == "" {
		in.Code = "CUSTOM_" + strings.ToUpper(uuid.NewString()[:8])
	}
	if in.RuleType == "" {
		in.RuleType = "custom"
	}
	if in.WindowSeconds <= 0 {
		in.WindowSeconds = 60
	}
	if in.Threshold <= 0 {
		in.Threshold = 1
	}
	if in.EventLevel == "" {
		in.EventLevel = model.LevelMedium
	}
	if in.CooldownSeconds < 0 {
		in.CooldownSeconds = 180
	}
	condJSON, _ := json.Marshal(in.Condition)
	now := time.Now().UTC()

	e.store.WriteMu.Lock()
	res, err := e.store.WriteDB.Exec(`
INSERT INTO detection_rules(code, name, description, rule_type, window_seconds, threshold, condition_json,
    event_level, risk_score, generate_alert, aggregate_enabled, cooldown_seconds, enabled, is_builtin, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		in.Code, in.Name, in.Description, in.RuleType, in.WindowSeconds, in.Threshold, string(condJSON),
		strings.ToUpper(in.EventLevel), in.RiskScore, boolToInt(in.GenerateAlert), boolToInt(in.AggregateEnabled),
		in.CooldownSeconds, boolToInt(in.Enabled), now, now)
	e.store.WriteMu.Unlock()
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	_ = e.ReloadRules()
	return e.GetRule(id)
}

func (e *Engine) UpdateRule(id int64, in model.DetectionRule) (*model.DetectionRule, error) {
	cur, err := e.GetRule(id)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = cur.Name
	}
	if in.WindowSeconds <= 0 {
		in.WindowSeconds = cur.WindowSeconds
	}
	if in.Threshold <= 0 {
		in.Threshold = cur.Threshold
	}
	if in.EventLevel == "" {
		in.EventLevel = cur.EventLevel
	}
	condJSON, _ := json.Marshal(in.Condition)
	now := time.Now().UTC()

	e.store.WriteMu.Lock()
	_, err = e.store.WriteDB.Exec(`
UPDATE detection_rules SET
    name=?, description=?, window_seconds=?, threshold=?, condition_json=?,
    event_level=?, risk_score=?, generate_alert=?, aggregate_enabled=?, cooldown_seconds=?, enabled=?, updated_at=?
WHERE id=?`,
		in.Name, in.Description, in.WindowSeconds, in.Threshold, string(condJSON),
		strings.ToUpper(in.EventLevel), in.RiskScore, boolToInt(in.GenerateAlert), boolToInt(in.AggregateEnabled),
		in.CooldownSeconds, boolToInt(in.Enabled), now, id)
	e.store.WriteMu.Unlock()
	if err != nil {
		return nil, err
	}
	_ = e.ReloadRules()
	return e.GetRule(id)
}

func (e *Engine) DeleteRule(id int64) error {
	cur, err := e.GetRule(id)
	if err != nil {
		return err
	}
	if cur.IsBuiltin {
		return errors.New("内置核心检测规则不可删除，可选择禁用")
	}
	e.store.WriteMu.Lock()
	_, err = e.store.WriteDB.Exec(`DELETE FROM detection_rules WHERE id = ?`, id)
	e.store.WriteMu.Unlock()
	if err == nil {
		_ = e.ReloadRules()
	}
	return err
}

// ReplaceAllRulesFromServer synchronizes a Probe's local detection_rules table with Server's authoritative ruleset.
func (e *Engine) ReplaceAllRulesFromServer(serverRules []model.DetectionRule) error {
	if len(serverRules) == 0 {
		return nil
	}
	now := time.Now().UTC()
	e.store.WriteMu.Lock()
	tx, err := e.store.WriteDB.Begin()
	if err != nil {
		e.store.WriteMu.Unlock()
		return err
	}
	if _, err := tx.Exec(`DELETE FROM detection_rules`); err != nil {
		_ = tx.Rollback()
		e.store.WriteMu.Unlock()
		return err
	}
	for _, r := range serverRules {
		condJSON, _ := json.Marshal(r.Condition)
		if _, err := tx.Exec(`
INSERT INTO detection_rules(id, code, name, description, rule_type, window_seconds, threshold, condition_json,
    event_level, risk_score, generate_alert, aggregate_enabled, cooldown_seconds, enabled, is_builtin, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.Code, r.Name, r.Description, r.RuleType, r.WindowSeconds, r.Threshold, string(condJSON),
			r.EventLevel, r.RiskScore, boolToInt(r.GenerateAlert), boolToInt(r.AggregateEnabled),
			r.CooldownSeconds, boolToInt(r.Enabled), boolToInt(r.IsBuiltin), now, now); err != nil {
			_ = tx.Rollback()
			e.store.WriteMu.Unlock()
			return err
		}
	}
	err = tx.Commit()
	e.store.WriteMu.Unlock()
	if err != nil {
		return err
	}
	return e.ReloadRules()
}

func (e *Engine) GetRule(id int64) (*model.DetectionRule, error) {
	list, err := e.ListRules()
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		if r.ID == id {
			cp := r
			return &cp, nil
		}
	}
	return nil, errors.New("规则不存在")
}

// ProcessEvent evaluates incoming event against all enabled sliding-window and custom rules.
func (e *Engine) ProcessEvent(ev *model.Event) {
	if ev == nil || ev.SourceIP == "" {
		return
	}
	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}

	hasTag := func(tag string) bool {
		for _, t := range ev.Tags {
			if t == tag {
				return true
			}
		}
		return false
	}

	obs := obsItem{
		ts:        now,
		eventID:   ev.EventID,
		port:      ev.DestinationPort,
		service:   ev.ServiceName,
		uri:       ev.RequestURI,
		eventType: ev.EventType,
		authCount: ev.AuthAttempts,
		isAnomaly: ev.EventType == model.EventProtocolAnomaly,
		isWebScan: ev.EventType == model.EventWebPathScan || hasTag("web_scan_path") || ev.EventType == model.EventNacosProbe,
		isRedisDg: hasTag("dangerous_redis_cmd"),
	}

	e.rulesMu.RLock()
	rules := append([]model.DetectionRule(nil), e.rules...)
	e.rulesMu.RUnlock()

	maxWindow := 300 * time.Second
	for _, r := range rules {
		if d := time.Duration(r.WindowSeconds) * time.Second; d > maxWindow {
			maxWindow = d
		}
	}

	e.stateMu.Lock()
	e.opCount++
	// Prune IP window
	ipSlice := append(e.ipWindows[ev.SourceIP], obs)
	cutoffMax := now.Add(-maxWindow)
	pruned := ipSlice[:0]
	for _, item := range ipSlice {
		if !item.ts.Before(cutoffMax) {
			pruned = append(pruned, item)
		}
	}
	// Bound per-IP sliding history to 512 events max
	if len(pruned) > 512 {
		pruned = pruned[len(pruned)-512:]
	}
	e.ipWindows[ev.SourceIP] = pruned
	ipSnapshot := append([]obsItem(nil), pruned...)

	// Prune per-port distributed scan window
	var portSnapshot []portSourceObs
	if ev.DestinationPort > 0 {
		ps := append(e.portWindows[ev.DestinationPort], portSourceObs{
			ts: now, sourceIP: ev.SourceIP, eventID: ev.EventID, service: ev.ServiceName,
		})
		pPruned := ps[:0]
		for _, p := range ps {
			if !p.ts.Before(cutoffMax) {
				pPruned = append(pPruned, p)
			}
		}
		if len(pPruned) > 512 {
			pPruned = pPruned[len(pPruned)-512:]
		}
		e.portWindows[ev.DestinationPort] = pPruned
		portSnapshot = append([]portSourceObs(nil), pPruned...)
	}

	// Periodic global garbage collection of stale IPs to prevent unbounded cache
	if e.opCount%500 == 0 {
		for ip, list := range e.ipWindows {
			if len(list) == 0 || list[len(list)-1].ts.Before(cutoffMax) {
				delete(e.ipWindows, ip)
			}
		}
		for k, exp := range e.cooldowns {
			if now.After(exp) {
				delete(e.cooldowns, k)
				delete(e.activeBehav, k)
			}
		}
	}
	e.stateMu.Unlock()

	for i := range rules {
		r := &rules[i]
		if !r.Enabled {
			continue
		}
		winCutoff := now.Add(-time.Duration(r.WindowSeconds) * time.Second)
		e.evaluateRule(ev, r, winCutoff, ipSnapshot, portSnapshot)
	}
}

func (e *Engine) evaluateRule(ev *model.Event, r *model.DetectionRule, winCutoff time.Time, ipItems []obsItem, portItems []portSourceObs) {
	var matchedIDs []string
	portSet := make(map[int]struct{})
	svcSet := make(map[string]struct{})
	uriSet := make(map[string]struct{})
	var firstTs, lastTs time.Time

	collect := func(item obsItem) {
		matchedIDs = append(matchedIDs, item.eventID)
		if item.port > 0 {
			portSet[item.port] = struct{}{}
		}
		if item.service != "" {
			svcSet[item.service] = struct{}{}
		}
		if item.uri != "" {
			uriSet[item.uri] = struct{}{}
		}
		if firstTs.IsZero() || item.ts.Before(firstTs) {
			firstTs = item.ts
		}
		if lastTs.IsZero() || item.ts.After(lastTs) {
			lastTs = item.ts
		}
	}

	var behaviorName, behaviorType, desc string
	triggered := false

	switch r.RuleType {
	case "multi_port_scan":
		for _, it := range ipItems {
			if !it.ts.Before(winCutoff) {
				collect(it)
			}
		}
		if len(portSet) >= r.Threshold {
			triggered = true
			behaviorName = "多端口服务扫描"
			behaviorType = model.EventMultiPortScan
			desc = fmt.Sprintf("同一来源 IP (%s) 在 %d 秒内连续探测 %d 个不同端口", ev.SourceIP, r.WindowSeconds, len(portSet))
		}

	case "multi_service_scan":
		for _, it := range ipItems {
			if !it.ts.Before(winCutoff) {
				collect(it)
			}
		}
		if len(svcSet) >= r.Threshold {
			triggered = true
			behaviorName = "多服务横向探测"
			behaviorType = model.EventMultiPortScan
			desc = fmt.Sprintf("同一来源 IP (%s) 在 %d 秒内连续探测 %d 类不同服务", ev.SourceIP, r.WindowSeconds, len(svcSet))
		}

	case "high_freq_port":
		cnt := 0
		for _, it := range ipItems {
			if !it.ts.Before(winCutoff) && it.port == ev.DestinationPort {
				cnt++
				collect(it)
			}
		}
		if cnt >= r.Threshold {
			triggered = true
			behaviorName = "单端口高频访问"
			behaviorType = model.EventHighFrequencyAccess
			desc = fmt.Sprintf("来源 IP (%s) 在 %d 秒内高频访问端口 %d 共 %d 次", ev.SourceIP, r.WindowSeconds, ev.DestinationPort, cnt)
		}

	case "high_freq_http":
		if ev.Protocol != "HTTP" && ev.Protocol != "HTTPS" && ev.Protocol != "NACOS" {
			return
		}
		cnt := 0
		for _, it := range ipItems {
			if !it.ts.Before(winCutoff) && it.uri != "" {
				cnt++
				collect(it)
			}
		}
		if cnt >= r.Threshold || len(uriSet) >= maxInt(4, r.Threshold/2) {
			triggered = true
			behaviorName = "HTTP 高频请求与目录枚举"
			behaviorType = model.EventHighFrequencyAccess
			desc = fmt.Sprintf("来源 IP (%s) 在 %d 秒内发起 %d 次 HTTP 请求，覆盖 %d 个不同 URI", ev.SourceIP, r.WindowSeconds, cnt, len(uriSet))
		}

	case "web_path_scan":
		if !strings.Contains(ev.EventType, "Web") && ev.EventType != model.EventNacosProbe {
			return
		}
		cnt := 0
		for _, it := range ipItems {
			if !it.ts.Before(winCutoff) && it.isWebScan {
				cnt++
				collect(it)
			}
		}
		if cnt >= r.Threshold {
			triggered = true
			behaviorName = "Web 敏感路径扫描"
			behaviorType = model.EventWebPathScan
			desc = fmt.Sprintf("来源 IP (%s) 在 %d 秒内探测 %d 个敏感 Web/Nacos 路径", ev.SourceIP, r.WindowSeconds, cnt)
		}

	case "high_freq_auth":
		if ev.AuthAttempts <= 0 {
			return
		}
		totalAuth := 0
		for _, it := range ipItems {
			if !it.ts.Before(winCutoff) && it.authCount > 0 {
				totalAuth += it.authCount
				collect(it)
			}
		}
		if totalAuth >= r.Threshold {
			triggered = true
			behaviorName = "高频认证暴力破解尝试"
			behaviorType = model.EventSuspiciousAttack
			desc = fmt.Sprintf("来源 IP (%s) 在 %d 秒内累计提交 %d 次认证尝试", ev.SourceIP, r.WindowSeconds, totalAuth)
		}

	case "protocol_anomaly":
		if ev.EventType != model.EventProtocolAnomaly {
			return
		}
		cnt := 0
		for _, it := range ipItems {
			if !it.ts.Before(winCutoff) && it.isAnomaly {
				cnt++
				collect(it)
			}
		}
		if cnt >= r.Threshold {
			triggered = true
			behaviorName = "连续异常协议交互"
			behaviorType = model.EventProtocolAnomaly
			desc = fmt.Sprintf("来源 IP (%s) 在 %d 秒内发送 %d 次畸形或非预期协议数据", ev.SourceIP, r.WindowSeconds, cnt)
		}

	case "redis_dangerous_cmd":
		hasDg := false
		for _, t := range ev.Tags {
			if t == "dangerous_redis_cmd" {
				hasDg = true
			}
		}
		if !hasDg {
			return
		}
		for _, it := range ipItems {
			if !it.ts.Before(winCutoff) && it.isRedisDg {
				collect(it)
			}
		}
		if len(matchedIDs) >= r.Threshold {
			triggered = true
			behaviorName = "Redis 高危入侵命令尝试"
			behaviorType = model.EventSuspiciousAttack
			desc = fmt.Sprintf("来源 IP (%s) 尝试执行 Redis 高危命令 (%s)", ev.SourceIP, ev.CommandType)
		}

	case "distributed_port_scan":
		distinctIPs := make(map[string]struct{})
		for _, p := range portItems {
			if !p.ts.Before(winCutoff) {
				distinctIPs[p.sourceIP] = struct{}{}
				matchedIDs = append(matchedIDs, p.eventID)
				if ev.DestinationPort > 0 {
					portSet[ev.DestinationPort] = struct{}{}
				}
				if p.service != "" {
					svcSet[p.service] = struct{}{}
				}
				if firstTs.IsZero() || p.ts.Before(firstTs) {
					firstTs = p.ts
				}
				if lastTs.IsZero() || p.ts.After(lastTs) {
					lastTs = p.ts
				}
			}
		}
		if len(distinctIPs) >= r.Threshold {
			triggered = true
			behaviorName = "多源 IP 集中探测同一端口"
			behaviorType = model.EventSuspiciousBehavior
			desc = fmt.Sprintf("端口 %d (%s) 在 %d 秒内被 %d 个不同来源 IP 集中访问", ev.DestinationPort, ev.ServiceName, r.WindowSeconds, len(distinctIPs))
		}

	case "custom":
		if matchCustomRule(ev, r.Condition) {
			collect(obsItem{ts: ev.Timestamp, eventID: ev.EventID, port: ev.DestinationPort, service: ev.ServiceName, uri: ev.RequestURI})
			triggered = true
			behaviorName = r.Name
			behaviorType = model.EventCustomRuleMatch
			desc = fmt.Sprintf("命中自定义检测规则 [%s]: %s", r.Name, ev.RequestSummary)
		}
	}

	if !triggered {
		return
	}

	ev.DetectionRule = r.Name
	ev.Tags = appendUniqueTag(ev.Tags, r.Code)

	ports := sortedInts(portSet)
	svcs := sortedStrings(svcSet)

	cdKey := fmt.Sprintf("%s|%d", ev.SourceIP, r.ID)
	if r.RuleType == "distributed_port_scan" {
		cdKey = fmt.Sprintf("PORT:%d|%d", ev.DestinationPort, r.ID)
	}

	now := time.Now().UTC()
	e.stateMu.Lock()
	until := e.cooldowns[cdKey]
	existingBehavID := e.activeBehav[cdKey]
	inCooldown := !until.IsZero() && now.Before(until)
	if !inCooldown {
		cdSec := r.CooldownSeconds
		if cdSec <= 0 {
			cdSec = 180
		}
		e.cooldowns[cdKey] = now.Add(time.Duration(cdSec) * time.Second)
	}
	e.stateMu.Unlock()

	be := e.upsertBehaviorEvent(existingBehavID, inCooldown && r.AggregateEnabled, ev.ProbeID, behaviorName, behaviorType, r.EventLevel, desc, ev.SourceIP, r.ID, r.Name, ports, svcs, matchedIDs, firstTs, lastTs, r.RiskScore)
	if be != nil && !inCooldown {
		e.stateMu.Lock()
		e.activeBehav[cdKey] = be.ID
		e.stateMu.Unlock()
	}

	if r.GenerateAlert && e.alertMgr != nil && be != nil {
		_, _, _ = e.alertMgr.CreateOrAggregate(alert.TriggerInput{
			ProbeID:         ev.ProbeID,
			ProbeName:       ev.ProbeName,
			ProbeIP:         ev.ProbeIP,
			Title:           behaviorName,
			Level:           r.EventLevel,
			SourceIP:        ev.SourceIP,
			DestinationIP:   ev.DestinationIP,
			DestinationPort: ev.DestinationPort,
			Ports:           ports,
			Services:        svcs,
			EventType:       behaviorType,
			RuleID:          r.ID,
			RuleName:        r.Name,
			BehaviorEventID: be.ID,
			EventIDs:        matchedIDs,
			RiskScore:       r.RiskScore,
			Summary:         desc,
			CooldownSeconds: r.CooldownSeconds,
			Aggregate:       r.AggregateEnabled,
		})
	}

	if !inCooldown && be != nil {
		e.hooksMu.RLock()
		hooks := append([]BehaviorHook(nil), e.hooks...)
		e.hooksMu.RUnlock()
		for _, h := range hooks {
			h(be, r)
		}
	}
}

func (e *Engine) upsertBehaviorEvent(existingID string, updateExisting bool, probeID, name, evType, level, desc, srcIP string, ruleID int64, ruleName string, ports []int, svcs, eventIDs []string, firstSeen, lastSeen time.Time, riskDelta float64) *model.BehaviorEvent {
	now := time.Now().UTC()
	if probeID == "" {
		probeID = "local"
	}
	if firstSeen.IsZero() {
		firstSeen = now
	}
	if lastSeen.IsZero() {
		lastSeen = now
	}
	portsJSON, _ := json.Marshal(ports)
	svcsJSON, _ := json.Marshal(svcs)
	eidsJSON, _ := json.Marshal(eventIDs)

	e.store.WriteMu.Lock()
	defer e.store.WriteMu.Unlock()

	if updateExisting && existingID != "" {
		_, err := e.store.WriteDB.Exec(`
UPDATE behavior_events SET
    description = ?, event_count = ?, ports_json = ?, services_json = ?, event_ids_json = ?, last_seen = ?
WHERE id = ?`, desc, len(eventIDs), string(portsJSON), string(svcsJSON), string(eidsJSON), lastSeen.UTC(), existingID)
		if err == nil {
			return &model.BehaviorEvent{
				ID: existingID, ProbeID: probeID, BehaviorName: name, EventType: evType, EventLevel: level,
				Description: desc, SourceIP: srcIP, RuleID: ruleID, RuleName: ruleName,
				EventCount: len(eventIDs), Ports: ports, Services: svcs, EventIDs: eventIDs,
				FirstSeen: firstSeen, LastSeen: lastSeen, RiskDelta: riskDelta, CreatedAt: now,
			}
		}
	}

	newID := uuid.NewString()
	_, err := e.store.WriteDB.Exec(`
INSERT INTO behavior_events(
    id, probe_id, behavior_name, event_type, event_level, description, source_ip, rule_id, rule_name,
    event_count, ports_json, services_json, event_ids_json, first_seen, last_seen, risk_delta, alert_id, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
		newID, probeID, name, evType, level, desc, srcIP, ruleID, ruleName,
		len(eventIDs), string(portsJSON), string(svcsJSON), string(eidsJSON),
		firstSeen.UTC(), lastSeen.UTC(), riskDelta, now)
	if err != nil {
		return nil
	}
	return &model.BehaviorEvent{
		ID: newID, ProbeID: probeID, BehaviorName: name, EventType: evType, EventLevel: level,
		Description: desc, SourceIP: srcIP, RuleID: ruleID, RuleName: ruleName,
		EventCount: len(eventIDs), Ports: ports, Services: svcs, EventIDs: eventIDs,
		FirstSeen: firstSeen, LastSeen: lastSeen, RiskDelta: riskDelta, CreatedAt: now,
	}
}

func matchCustomRule(ev *model.Event, cond map[string]any) bool {
	if len(cond) == 0 {
		return false
	}
	matchedAnyCriterion := false
	if proto, ok := cond["protocol"].(string); ok && proto != "" {
		matchedAnyCriterion = true
		if !strings.EqualFold(ev.Protocol, proto) {
			return false
		}
	}
	if portF, ok := cond["port"].(float64); ok && portF > 0 {
		matchedAnyCriterion = true
		if ev.DestinationPort != int(portF) {
			return false
		}
	}
	if uriSub, ok := cond["uri_contains"].(string); ok && uriSub != "" {
		matchedAnyCriterion = true
		if !strings.Contains(strings.ToLower(ev.RequestURI), strings.ToLower(uriSub)) {
			return false
		}
	}
	if uriRe, ok := cond["uri_regex"].(string); ok && uriRe != "" {
		matchedAnyCriterion = true
		re, err := regexp.Compile(uriRe)
		if err != nil || !re.MatchString(ev.RequestURI) {
			return false
		}
	}
	if uaSub, ok := cond["user_agent_contains"].(string); ok && uaSub != "" {
		matchedAnyCriterion = true
		if !strings.Contains(strings.ToLower(ev.UserAgent), strings.ToLower(uaSub)) {
			return false
		}
	}
	if kw, ok := cond["keyword"].(string); ok && kw != "" {
		matchedAnyCriterion = true
		kwl := strings.ToLower(kw)
		if !strings.Contains(strings.ToLower(ev.RequestSummary), kwl) &&
			!strings.Contains(strings.ToLower(ev.RawDataSummary), kwl) &&
			!strings.Contains(strings.ToLower(ev.ClientBanner), kwl) {
			return false
		}
	}
	return matchedAnyCriterion
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func sortedInts(m map[int]struct{}) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func sortedStrings(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func appendUniqueTag(tags []string, t string) []string {
	for _, existing := range tags {
		if existing == t {
			return tags
		}
	}
	return append(tags, t)
}
