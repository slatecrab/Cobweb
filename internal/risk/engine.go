package risk

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"nettrap/internal/config"
	"nettrap/internal/model"
	"nettrap/internal/storage"
	"nettrap/internal/ws"
)

type Weights struct {
	HalfLifeHours    float64            `json:"half_life_hours"`
	MaxScore         float64            `json:"max_score"`
	LowMax           float64            `json:"low_max"`
	MediumMax        float64            `json:"medium_max"`
	HighMax          float64            `json:"high_max"`
	ActionBaseScores map[string]float64 `json:"action_base_scores"`
}

type repeatEntry struct {
	count int
	ts    time.Time
}

type Engine struct {
	store *storage.Store
	cfg   *config.Config
	wsHub *ws.Hub

	mu      sync.RWMutex
	weights Weights

	repMu  sync.Mutex
	repMap map[string]*repeatEntry
}

func NewEngine(store *storage.Store, cfg *config.Config, wsHub *ws.Hub) *Engine {
	e := &Engine{
		store:  store,
		cfg:    cfg,
		wsHub:  wsHub,
		repMap: make(map[string]*repeatEntry),
	}
	e.ReloadSettings()
	return e
}

func (e *Engine) ReloadSettings() {
	w := Weights{
		HalfLifeHours: e.cfg.Risk.HalfLifeHours,
		MaxScore:      e.cfg.Risk.MaxScore,
		LowMax:        e.cfg.Risk.LowMax,
		MediumMax:     e.cfg.Risk.MediumMax,
		HighMax:       e.cfg.Risk.HighMax,
		ActionBaseScores: map[string]float64{
			"tcp_connect":        1,
			"service_probe":      3,
			"web_scan_path":      5,
			"high_frequency":     5,
			"protocol_anomaly":   10,
			"multi_port_scan":    15,
			"high_freq_auth":     15,
			"redis_dangerous":    15,
			"multi_service_scan": 25,
		},
	}
	if _, kv, err := e.store.GetSettings(); err == nil {
		parseF := func(k string, dst *float64) {
			if v, ok := kv[k]; ok && v != "" {
				if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
					*dst = f
				}
			}
		}
		parseF("risk_half_life_hours", &w.HalfLifeHours)
		parseF("risk_max_score", &w.MaxScore)
		parseF("risk_threshold_low", &w.LowMax)
		parseF("risk_threshold_medium", &w.MediumMax)
		parseF("risk_threshold_high", &w.HighMax)

		settingMap := map[string]string{
			"score_tcp_connect":        "tcp_connect",
			"score_service_probe":      "service_probe",
			"score_web_scan_path":      "web_scan_path",
			"score_high_frequency":     "high_frequency",
			"score_protocol_anomaly":   "protocol_anomaly",
			"score_multi_port_scan":    "multi_port_scan",
			"score_high_freq_auth":     "high_freq_auth",
			"score_redis_dangerous":    "redis_dangerous",
			"score_multi_service_scan": "multi_service_scan",
		}
		for sk, ak := range settingMap {
			if v, ok := kv[sk]; ok && v != "" {
				if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
					w.ActionBaseScores[ak] = f
				}
			}
		}
	}
	e.mu.Lock()
	e.weights = w
	e.mu.Unlock()
}

func (e *Engine) GetWeights() Weights {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := e.weights
	cp.ActionBaseScores = make(map[string]float64, len(e.weights.ActionBaseScores))
	for k, v := range e.weights.ActionBaseScores {
		cp.ActionBaseScores[k] = v
	}
	return cp
}

func (e *Engine) ClassifyRiskLevel(score float64) string {
	w := e.GetWeights()
	switch {
	case score <= w.LowMax:
		return model.RiskLow
	case score <= w.MediumMax:
		return model.RiskMedium
	case score <= w.HighMax:
		return model.RiskHigh
	default:
		return model.RiskCritical
	}
}

func applyDecay(score float64, lastAt, now time.Time, halfLifeHours float64) (decayed float64, decayLoss float64) {
	if score <= 0 || lastAt.IsZero() || !now.After(lastAt) || halfLifeHours <= 0 {
		return score, 0
	}
	hours := now.Sub(lastAt).Hours()
	factor := math.Pow(2, -hours/halfLifeHours)
	decayed = round2(score * factor)
	if decayed < 0.05 {
		decayed = 0
	}
	return decayed, round2(score - decayed)
}

func (e *Engine) repeatWeight(ip, actionKey string, port int, now time.Time) float64 {
	e.repMu.Lock()
	defer e.repMu.Unlock()
	if len(e.repMap) > 4096 {
		for k := range e.repMap {
			delete(e.repMap, k)
			if len(e.repMap) <= 2048 {
				break
			}
		}
	}
	key := ip + "|" + actionKey + "|" + strconv.Itoa(port)
	ent, ok := e.repMap[key]
	if !ok || now.Sub(ent.ts) > 5*time.Minute {
		e.repMap[key] = &repeatEntry{count: 1, ts: now}
		return 1.0
	}
	ent.count++
	ent.ts = now
	// Diminishing weight on ordinary repeated connections so benign health checks don't saturate 100
	if actionKey == "tcp_connect" || actionKey == "service_probe" {
		return 1.0 / math.Sqrt(float64(ent.count))
	}
	// Slight escalation for repeated active attacks/auth probes
	if ent.count >= 4 {
		return 1.25
	}
	return 1.0
}

// ScoreEvent computes decayed score + incremental event behavior delta and updates ip_profiles & ip_risk_history.
func (e *Engine) ScoreEvent(ev *model.Event) {
	if ev == nil || ev.SourceIP == "" {
		return
	}
	w := e.GetWeights()
	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}

	actionKey, label := classifyEventAction(ev)
	base := w.ActionBaseScores[actionKey]
	if base <= 0 {
		base = 1
	}

	lvlFactor := 1.0
	switch ev.EventLevel {
	case model.LevelMedium:
		lvlFactor = 1.15
	case model.LevelHigh:
		lvlFactor = 1.3
	case model.LevelCritical:
		lvlFactor = 1.5
	}
	repFactor := e.repeatWeight(ev.SourceIP, actionKey, ev.DestinationPort, now)
	delta := round2(base * lvlFactor * repFactor)

	newScore := e.applyDeltaToProfile(ev.SourceIP, actionKey, label, ev.DetectionRule, ev.EventID, delta, now, w)
	ev.RiskScore = newScore
}

// ScoreBehavior applies aggregated scan/rule weights when Detector identifies a multi-port/multi-service/custom rule match.
func (e *Engine) ScoreBehavior(be *model.BehaviorEvent, rule *model.DetectionRule) {
	if be == nil || be.SourceIP == "" {
		return
	}
	w := e.GetWeights()
	now := be.LastSeen
	if now.IsZero() {
		now = time.Now().UTC()
	}

	actionKey := "custom_rule"
	delta := be.RiskDelta
	if rule != nil {
		switch rule.RuleType {
		case "multi_port_scan":
			actionKey = "multi_port_scan"
			delta = w.ActionBaseScores["multi_port_scan"]
		case "multi_service_scan":
			actionKey = "multi_service_scan"
			delta = w.ActionBaseScores["multi_service_scan"]
		case "high_freq_port", "high_freq_http":
			actionKey = "high_frequency"
			delta = w.ActionBaseScores["high_frequency"]
		case "web_path_scan":
			actionKey = "web_scan_path"
			delta = w.ActionBaseScores["web_scan_path"]
		case "high_freq_auth":
			actionKey = "high_freq_auth"
			delta = w.ActionBaseScores["high_freq_auth"]
		case "protocol_anomaly":
			actionKey = "protocol_anomaly"
			delta = w.ActionBaseScores["protocol_anomaly"]
		case "redis_dangerous_cmd":
			actionKey = "redis_dangerous"
			delta = w.ActionBaseScores["redis_dangerous"]
		default:
			delta = rule.RiskScore
		}
	}

	// Multi-service breadth bonus
	if len(be.Services) >= 5 {
		delta += 5
	}
	newScore := e.applyDeltaToProfile(be.SourceIP, actionKey, be.BehaviorName, be.RuleName, be.ID, round2(delta), now, w)

	if be.AlertID > 0 {
		e.store.WriteMu.Lock()
		_, _ = e.store.WriteDB.Exec(`UPDATE alerts SET risk_score = ? WHERE id = ? AND risk_score < ?`, newScore, be.AlertID, newScore)
		e.store.WriteMu.Unlock()
	}
}

func (e *Engine) applyDeltaToProfile(ip, actionKey, triggerLabel, ruleName, eventID string, delta float64, now time.Time, w Weights) float64 {
	e.store.WriteMu.Lock()
	var prevScore, maxScore float64
	var bdStr string
	var lastDecay time.Time
	err := e.store.WriteDB.QueryRow(`
SELECT current_risk_score, max_risk_score, raw_score_breakdown_json, last_decay_at
FROM ip_profiles WHERE source_ip = ?`, ip).Scan(&prevScore, &maxScore, &bdStr, &lastDecay)

	breakdown := make(map[string]float64)
	if err == nil {
		_ = json.Unmarshal([]byte(bdStr), &breakdown)
	} else {
		lastDecay = now
	}

	decayed, decayLoss := applyDecay(prevScore, lastDecay, now, w.HalfLifeHours)
	if decayLoss > 0 && prevScore > 0 {
		ratio := decayed / prevScore
		for k, v := range breakdown {
			breakdown[k] = round2(v * ratio)
		}
	}

	after := decayed + delta
	if after > w.MaxScore {
		after = w.MaxScore
	}
	after = round2(after)
	if after > maxScore {
		maxScore = after
	}
	breakdown[actionKey] = round2(breakdown[actionKey] + delta)
	bdJSON, _ := json.Marshal(breakdown)
	lvl := classifyWithWeights(after, w)

	_, _ = e.store.WriteDB.Exec(`
UPDATE ip_profiles SET
    current_risk_score = ?,
    raw_score_breakdown_json = ?,
    max_risk_score = ?,
    risk_level = ?,
    last_decay_at = ?,
    updated_at = ?
WHERE source_ip = ?`, after, string(bdJSON), maxScore, lvl, now.UTC(), now.UTC(), ip)

	_, _ = e.store.WriteDB.Exec(`
INSERT INTO ip_risk_history(source_ip, score_before, score_after, delta, risk_level, trigger_behavior, rule_name, event_id, decay_applied, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ip, prevScore, after, delta, lvl, triggerLabel, ruleName, eventID, decayLoss, now.UTC())

	if after >= 40 {
		_, _ = e.store.WriteDB.Exec(`
INSERT OR IGNORE INTO ip_tags(source_ip, tag, source_type, reason, created_at)
VALUES (?, 'Suspicious', 'auto', '累计动态风险分值达到高风险阈值', ?)`, ip, now.UTC())
	}
	e.store.WriteMu.Unlock()
	return after
}

// RunScheduledDecay decays scores of idle active IPs and records significant decay steps in ip_risk_history.
func (e *Engine) RunScheduledDecay(at time.Time) (int, error) {
	w := e.GetWeights()
	if at.IsZero() {
		at = time.Now().UTC()
	}

	rows, err := e.store.ReadDB.Query(`
SELECT source_ip, current_risk_score, raw_score_breakdown_json, last_decay_at
FROM ip_profiles WHERE current_risk_score > 0`)
	if err != nil {
		return 0, err
	}
	type item struct {
		ip        string
		score     float64
		bdStr     string
		lastDecay time.Time
	}
	var candidates []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.ip, &it.score, &it.bdStr, &it.lastDecay); err == nil {
			candidates = append(candidates, it)
		}
	}
	_ = rows.Close()

	updated := 0
	for _, it := range candidates {
		decayed, loss := applyDecay(it.score, it.lastDecay, at, w.HalfLifeHours)
		if loss < 0.2 {
			continue
		}
		bd := make(map[string]float64)
		_ = json.Unmarshal([]byte(it.bdStr), &bd)
		if it.score > 0 {
			ratio := decayed / it.score
			for k, v := range bd {
				bd[k] = round2(v * ratio)
			}
		}
		bdJSON, _ := json.Marshal(bd)
		lvl := classifyWithWeights(decayed, w)

		e.store.WriteMu.Lock()
		_, err := e.store.WriteDB.Exec(`
UPDATE ip_profiles SET current_risk_score = ?, raw_score_breakdown_json = ?, risk_level = ?, last_decay_at = ?, updated_at = ?
WHERE source_ip = ?`, decayed, string(bdJSON), lvl, at.UTC(), at.UTC(), it.ip)
		if err == nil {
			_, _ = e.store.WriteDB.Exec(`
INSERT INTO ip_risk_history(source_ip, score_before, score_after, delta, risk_level, trigger_behavior, rule_name, event_id, decay_applied, created_at)
VALUES (?, ?, ?, ?, ?, '时间自然衰减', '', '', ?, ?)`,
				it.ip, it.score, decayed, -loss, lvl, loss, at.UTC())
			updated++
		}
		e.store.WriteMu.Unlock()
	}
	return updated, nil
}

func (e *Engine) GetHistory(ip string, limit int) ([]model.IPRiskHistory, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := e.store.ReadDB.Query(`
SELECT id, source_ip, score_before, score_after, delta, risk_level, trigger_behavior, rule_name, event_id, decay_applied, created_at
FROM ip_risk_history WHERE source_ip = ? ORDER BY created_at ASC, id ASC LIMIT ?`, strings.TrimSpace(ip), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.IPRiskHistory, 0)
	for rows.Next() {
		var h model.IPRiskHistory
		if err := rows.Scan(&h.ID, &h.SourceIP, &h.ScoreBefore, &h.ScoreAfter, &h.Delta, &h.RiskLevel, &h.TriggerBehavior, &h.RuleName, &h.EventID, &h.DecayApplied, &h.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (e *Engine) GetScoreDetail(ip string) (map[string]any, error) {
	w := e.GetWeights()
	var score, maxScore float64
	var lvl, bdStr string
	var lastDecay, lastSeen time.Time
	err := e.store.ReadDB.QueryRow(`
SELECT current_risk_score, max_risk_score, risk_level, raw_score_breakdown_json, last_decay_at, last_seen
FROM ip_profiles WHERE source_ip = ?`, strings.TrimSpace(ip)).Scan(&score, &maxScore, &lvl, &bdStr, &lastDecay, &lastSeen)
	if err != nil {
		return nil, err
	}
	bd := make(map[string]float64)
	_ = json.Unmarshal([]byte(bdStr), &bd)

	now := time.Now().UTC()
	realtimeScore, pendingDecay := applyDecay(score, lastDecay, now, w.HalfLifeHours)
	realtimeLevel := classifyWithWeights(realtimeScore, w)

	hist, _ := e.GetHistory(ip, 100)

	ruleRows, _ := e.store.ReadDB.Query(`
SELECT DISTINCT rule_name, MAX(created_at) FROM ip_risk_history
WHERE source_ip = ? AND rule_name != '' GROUP BY rule_name ORDER BY MAX(created_at) DESC LIMIT 10`, ip)
	recentRules := make([]map[string]any, 0)
	if ruleRows != nil {
		defer ruleRows.Close()
		for ruleRows.Next() {
			var rn, ts string
			if err := ruleRows.Scan(&rn, &ts); err == nil {
				recentRules = append(recentRules, map[string]any{"rule_name": rn, "last_triggered": ts})
			}
		}
	}

	evRows, _ := e.store.ReadDB.Query(`
SELECT event_id, event_type, event_level, destination_port, service_name, request_summary, risk_score, timestamp
FROM events WHERE source_ip = ? ORDER BY timestamp DESC LIMIT 15`, ip)
	assocEvents := make([]map[string]any, 0)
	if evRows != nil {
		defer evRows.Close()
		for evRows.Next() {
			var eid, et, el, svc, sum string
			var port int
			var rs float64
			var ts time.Time
			if err := evRows.Scan(&eid, &et, &el, &port, &svc, &sum, &rs, &ts); err == nil {
				assocEvents = append(assocEvents, map[string]any{
					"event_id": eid, "event_type": et, "event_level": el, "destination_port": port,
					"service_name": svc, "request_summary": sum, "risk_score": rs, "timestamp": ts,
				})
			}
		}
	}

	return map[string]any{
		"source_ip":            ip,
		"stored_score":         score,
		"current_score":        realtimeScore,
		"max_risk_score":       maxScore,
		"risk_level":           realtimeLevel,
		"score_breakdown":      bd,
		"recent_rules":         recentRules,
		"decay_info": map[string]any{
			"half_life_hours":      w.HalfLifeHours,
			"last_decay_at":        lastDecay,
			"pending_decay_points": pendingDecay,
			"hours_since_last_seen": round2(now.Sub(lastSeen).Hours()),
		},
		"thresholds": map[string]any{
			"low_max":    w.LowMax,
			"medium_max": w.MediumMax,
			"high_max":   w.HighMax,
			"max_score":  w.MaxScore,
		},
		"history":           hist,
		"associated_events": assocEvents,
	}, nil
}

func classifyEventAction(ev *model.Event) (string, string) {
	for _, t := range ev.Tags {
		if t == "dangerous_redis_cmd" {
			return "redis_dangerous", "Redis 异常高危命令"
		}
	}
	switch ev.EventType {
	case model.EventTCPConnection:
		return "tcp_connect", "单次普通连接"
	case model.EventWebPathScan, model.EventNacosProbe:
		return "web_scan_path", "Web/Nacos 敏感路径扫描"
	case model.EventProtocolAnomaly:
		return "protocol_anomaly", "异常协议数据探测"
	case model.EventMultiPortScan:
		return "multi_port_scan", "多端口扫描"
	case model.EventHighFrequencyAccess:
		return "high_frequency", "高频访问"
	default:
		if ev.AuthAttempts > 0 {
			return "service_probe", "服务认证探测"
		}
		return "service_probe", "网络服务探测"
	}
}

func classifyWithWeights(score float64, w Weights) string {
	switch {
	case score <= w.LowMax:
		return model.RiskLow
	case score <= w.MediumMax:
		return model.RiskMedium
	case score <= w.HighMax:
		return model.RiskHigh
	default:
		return model.RiskCritical
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
