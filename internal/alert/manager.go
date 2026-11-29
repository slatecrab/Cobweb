package alert

import (
	"bytes"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"nettrap/internal/crypto"
	"nettrap/internal/model"
	"nettrap/internal/storage"
	"nettrap/internal/ws"
)

type AlertHook func(a *model.Alert)

type Manager struct {
	store     *storage.Store
	wsHub     *ws.Hub
	probeID   string
	probeName string
	probeIP   string

	hooksMu sync.RWMutex
	hooks   []AlertHook
}

func NewManager(store *storage.Store, wsHub *ws.Hub) *Manager {
	return &Manager{
		store:     store,
		wsHub:     wsHub,
		probeID:   "local",
		probeName: "本地探针",
	}
}

func (m *Manager) SetProbeIdentity(probeID, probeName, probeIP string) {
	if probeID != "" {
		m.probeID = probeID
	}
	if probeName != "" {
		m.probeName = probeName
	}
	m.probeIP = probeIP
}

func (m *Manager) RegisterHook(h AlertHook) {
	m.hooksMu.Lock()
	defer m.hooksMu.Unlock()
	m.hooks = append(m.hooks, h)
}

type TriggerInput struct {
	ProbeID         string
	ProbeName       string
	ProbeIP         string
	Title           string
	Level           string
	SourceIP        string
	DestinationIP   string
	DestinationPort int
	Ports           []int
	Services        []string
	EventType       string
	RuleID          int64
	RuleName        string
	BehaviorEventID string
	EventIDs        []string
	RiskScore       float64
	Summary         string
	CooldownSeconds int
	Aggregate       bool
}

func (m *Manager) CreateOrAggregate(in TriggerInput) (*model.Alert, bool, error) {
	now := time.Now().UTC()
	pid := in.ProbeID
	if pid == "" {
		pid = m.probeID
	}
	pname := in.ProbeName
	if pname == "" {
		pname = m.probeName
	}
	pip := in.ProbeIP
	if pip == "" {
		pip = m.probeIP
	}

	fpRaw := fmt.Sprintf("%s|%s|%d|%s|%s", pid, in.SourceIP, in.RuleID, in.RuleName, in.EventType)
	fingerprint := crypto.SHA256Hex(fpRaw)[:24]
	cooldown := in.CooldownSeconds
	if cooldown <= 0 {
		cooldown = 180
	}

	m.store.WriteMu.Lock()
	var existingID int64
	var existingCount int
	var existingPortsStr, existingServicesStr string
	var existingFirstSeen, existingLastSeen time.Time
	cutoff := now.Add(-time.Duration(cooldown) * time.Second)

	err := m.store.WriteDB.QueryRow(`
SELECT id, event_count, ports_json, services_json, first_seen, last_seen
FROM alerts
WHERE fingerprint = ? AND alert_status IN ('unhandled', 'processing') AND last_seen >= ?
ORDER BY id DESC LIMIT 1`, fingerprint, cutoff).Scan(
		&existingID, &existingCount, &existingPortsStr, &existingServicesStr, &existingFirstSeen, &existingLastSeen)

	isNew := false
	var alertID int64

	tx, txErr := m.store.WriteDB.Begin()
	if txErr != nil {
		m.store.WriteMu.Unlock()
		return nil, false, txErr
	}

	if err == nil && in.Aggregate && existingID > 0 {
		alertID = existingID
		var oldPorts []int
		var oldSvcs []string
		_ = json.Unmarshal([]byte(existingPortsStr), &oldPorts)
		_ = json.Unmarshal([]byte(existingServicesStr), &oldSvcs)
		mergedPorts := mergeInts(oldPorts, in.Ports)
		mergedSvcs := mergeStrings(oldSvcs, in.Services)
		portsJSON, _ := json.Marshal(mergedPorts)
		svcsJSON, _ := json.Marshal(mergedSvcs)

		addCnt := len(in.EventIDs)
		if addCnt == 0 {
			addCnt = 1
		}
		newCount := existingCount + addCnt
		if len(in.EventIDs) > newCount {
			newCount = len(in.EventIDs)
		}

		// Reset synced=0 so updated aggregated alert count is re-synced to Server
		_, err = tx.Exec(`
UPDATE alerts SET
    alert_level = ?,
    ports_json = ?,
    services_json = ?,
    event_count = ?,
    risk_score = CASE WHEN ? > risk_score THEN ? ELSE risk_score END,
    summary = ?,
    behavior_event_id = CASE WHEN ? != '' THEN ? ELSE behavior_event_id END,
    last_seen = ?,
    updated_at = ?,
    synced = 0
WHERE id = ?`,
			in.Level, string(portsJSON), string(svcsJSON), newCount,
			in.RiskScore, in.RiskScore, in.Summary,
			in.BehaviorEventID, in.BehaviorEventID, now, now, alertID)
		if err != nil {
			_ = tx.Rollback()
			m.store.WriteMu.Unlock()
			return nil, false, err
		}
	} else {
		isNew = true
		portsJSON, _ := json.Marshal(mergeInts(nil, in.Ports))
		svcsJSON, _ := json.Marshal(mergeStrings(nil, in.Services))
		evCnt := len(in.EventIDs)
		if evCnt == 0 {
			evCnt = 1
		}
		uid := uuid.NewString()
		res, insErr := tx.Exec(`
INSERT INTO alerts(
    alert_uid, probe_id, probe_name, probe_ip,
    title, alert_level, alert_status, fingerprint, source_ip, destination_ip, destination_port,
    ports_json, services_json, event_type, rule_id, rule_name, behavior_event_id,
    event_count, risk_score, summary, notes, handle_history_json, first_seen, last_seen, created_at, updated_at, synced
) VALUES (?, ?, ?, ?, ?, ?, 'unhandled', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '[]', ?, ?, ?, ?, 0)`,
			uid, pid, pname, pip,
			in.Title, in.Level, fingerprint, in.SourceIP, in.DestinationIP, in.DestinationPort,
			string(portsJSON), string(svcsJSON), in.EventType, in.RuleID, in.RuleName, in.BehaviorEventID,
			evCnt, in.RiskScore, in.Summary, now, now, now, now)
		if insErr != nil {
			_ = tx.Rollback()
			m.store.WriteMu.Unlock()
			return nil, false, insErr
		}
		alertID, _ = res.LastInsertId()
		m.store.AddCounterTx(tx, "alerts:all", 1)
		m.store.AddCounterTx(tx, "alerts:probe:"+pid, 1)
		m.store.AddHourlyMetricTx(tx, now.Format("2006-01-02 15:00"), pid, 0, 1)
	}

	for _, eid := range in.EventIDs {
		if eid == "" {
			continue
		}
		_, _ = tx.Exec(`INSERT OR IGNORE INTO alert_event_relations(alert_id, event_id, created_at) VALUES (?, ?, ?)`,
			alertID, eid, now)
	}
	if in.BehaviorEventID != "" {
		_, _ = tx.Exec(`UPDATE behavior_events SET alert_id = ? WHERE id = ?`, alertID, in.BehaviorEventID)
	}
	if isNew {
		_, _ = tx.Exec(`UPDATE ip_profiles SET total_alerts = total_alerts + 1, last_alert_id = ?, updated_at = ? WHERE source_ip = ?`,
			alertID, now, in.SourceIP)
	}
	if err := tx.Commit(); err != nil {
		m.store.WriteMu.Unlock()
		return nil, false, err
	}
	m.store.WriteMu.Unlock()

	al, err := m.GetByID(alertID)
	if err != nil {
		return nil, isNew, err
	}

	if m.wsHub != nil {
		m.wsHub.Broadcast(ws.TopicAlerts, al)
	}
	if isNew {
		m.dispatchHooks(al)
	}
	return al, isNew, nil
}

// UpsertFromProbe idempotently stores or updates an Alert uploaded from a remote Probe onto the Server.
func (m *Manager) UpsertFromProbe(a *model.Alert) (*model.Alert, error) {
	if a == nil || a.AlertUID == "" {
		return nil, nil
	}
	now := time.Now().UTC()
	portsJSON, _ := json.Marshal(mergeInts(nil, a.Ports))
	svcsJSON, _ := json.Marshal(mergeStrings(nil, a.Services))
	if a.ProbeID == "" {
		a.ProbeID = "unknown"
	}

	m.store.WriteMu.Lock()
	var existingID int64
	err := m.store.WriteDB.QueryRow(`SELECT id FROM alerts WHERE alert_uid = ?`, a.AlertUID).Scan(&existingID)
	isNew := err != nil || existingID == 0

	tx, txErr := m.store.WriteDB.Begin()
	if txErr != nil {
		m.store.WriteMu.Unlock()
		return nil, txErr
	}

	var alertID int64
	if isNew {
		res, insErr := tx.Exec(`
INSERT INTO alerts(
    alert_uid, probe_id, probe_name, probe_ip,
    title, alert_level, alert_status, fingerprint, source_ip, destination_ip, destination_port,
    ports_json, services_json, event_type, rule_id, rule_name, behavior_event_id,
    event_count, risk_score, summary, notes, handle_history_json, first_seen, last_seen, created_at, updated_at, synced
) VALUES (?, ?, ?, ?, ?, ?, 'unhandled', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '[]', ?, ?, ?, ?, 1)`,
			a.AlertUID, a.ProbeID, a.ProbeName, a.ProbeIP,
			a.Title, a.AlertLevel, a.Fingerprint, a.SourceIP, a.DestinationIP, a.DestinationPort,
			string(portsJSON), string(svcsJSON), a.EventType, a.RuleID, a.RuleName, a.BehaviorEventID,
			a.EventCount, a.RiskScore, a.Summary, a.FirstSeen.UTC(), a.LastSeen.UTC(), a.CreatedAt.UTC(), now)
		if insErr != nil {
			_ = tx.Rollback()
			m.store.WriteMu.Unlock()
			return nil, insErr
		}
		alertID, _ = res.LastInsertId()
		m.store.AddCounterTx(tx, "alerts:all", 1)
		m.store.AddCounterTx(tx, "alerts:probe:"+a.ProbeID, 1)
		m.store.AddHourlyMetricTx(tx, a.CreatedAt.UTC().Format("2006-01-02 15:00"), a.ProbeID, 0, 1)
		_, _ = tx.Exec(`UPDATE ip_profiles SET total_alerts = total_alerts + 1, last_alert_id = ?, updated_at = ? WHERE source_ip = ?`,
			alertID, now, a.SourceIP)
	} else {
		alertID = existingID
		_, updErr := tx.Exec(`
UPDATE alerts SET
    probe_name = ?, probe_ip = ?, alert_level = ?, ports_json = ?, services_json = ?,
    event_count = MAX(event_count, ?),
    risk_score = MAX(risk_score, ?),
    summary = ?, last_seen = ?, updated_at = ?, synced = 1
WHERE id = ?`,
			a.ProbeName, a.ProbeIP, a.AlertLevel, string(portsJSON), string(svcsJSON),
			a.EventCount, a.RiskScore, a.Summary, a.LastSeen.UTC(), now, alertID)
		if updErr != nil {
			_ = tx.Rollback()
			m.store.WriteMu.Unlock()
			return nil, updErr
		}
	}

	for _, eid := range a.EventIDs {
		if eid != "" {
			_, _ = tx.Exec(`INSERT OR IGNORE INTO alert_event_relations(alert_id, event_id, created_at) VALUES (?, ?, ?)`, alertID, eid, now)
		}
	}

	if err := tx.Commit(); err != nil {
		m.store.WriteMu.Unlock()
		return nil, err
	}
	m.store.WriteMu.Unlock()

	saved, err := m.GetByID(alertID)
	if err != nil {
		return nil, err
	}
	if m.wsHub != nil {
		m.wsHub.Broadcast(ws.TopicAlerts, saved)
	}
	if isNew {
		m.dispatchHooks(saved)
	}
	return saved, nil
}

func (m *Manager) dispatchHooks(al *model.Alert) {
	m.hooksMu.RLock()
	hooks := append([]AlertHook(nil), m.hooks...)
	m.hooksMu.RUnlock()
	for _, h := range hooks {
		h(al)
	}
}

func (m *Manager) ListUnsynced(limit int) ([]*model.Alert, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := m.store.ReadDB.Query("SELECT "+alertCols+" FROM alerts WHERE synced = 0 ORDER BY updated_at ASC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*model.Alert, 0)
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	for _, a := range out {
		relRows, err := m.store.ReadDB.Query(`SELECT event_id FROM alert_event_relations WHERE alert_id = ? LIMIT 200`, a.ID)
		if err == nil {
			for relRows.Next() {
				var eid string
				if relRows.Scan(&eid) == nil {
					a.EventIDs = append(a.EventIDs, eid)
				}
			}
			_ = relRows.Close()
		}
	}
	return out, nil
}

func (m *Manager) MarkSynced(alertUIDs []string) error {
	if len(alertUIDs) == 0 {
		return nil
	}
	ph := make([]string, len(alertUIDs))
	args := make([]any, len(alertUIDs))
	for i, u := range alertUIDs {
		ph[i] = "?"
		args[i] = u
	}
	m.store.WriteMu.Lock()
	_, err := m.store.WriteDB.Exec("UPDATE alerts SET synced = 1 WHERE alert_uid IN ("+strings.Join(ph, ",")+")", args...)
	m.store.WriteMu.Unlock()
	return err
}

type QueryFilter struct {
	Page        int
	PageSize    int
	ProbeID     string
	AlertStatus string
	AlertLevel  string
	SourceIP    string
	EventType   string
	Keyword     string
	StartTime   *time.Time
	EndTime     *time.Time
}

const alertCols = `
id, alert_uid, probe_id, probe_name, probe_ip,
title, alert_level, alert_status, fingerprint, source_ip, destination_ip, destination_port,
ports_json, services_json, event_type, rule_id, rule_name, behavior_event_id,
event_count, risk_score, summary, notes, handle_history_json, first_seen, last_seen, created_at, updated_at, synced`

func scanAlert(scanner interface{ Scan(dest ...any) error }) (*model.Alert, error) {
	var a model.Alert
	var portsStr, svcsStr, histStr string
	var syncedInt int
	err := scanner.Scan(
		&a.ID, &a.AlertUID, &a.ProbeID, &a.ProbeName, &a.ProbeIP,
		&a.Title, &a.AlertLevel, &a.AlertStatus, &a.Fingerprint,
		&a.SourceIP, &a.DestinationIP, &a.DestinationPort, &portsStr, &svcsStr,
		&a.EventType, &a.RuleID, &a.RuleName, &a.BehaviorEventID,
		&a.EventCount, &a.RiskScore, &a.Summary, &a.Notes, &histStr,
		&a.FirstSeen, &a.LastSeen, &a.CreatedAt, &a.UpdatedAt, &syncedInt,
	)
	if err != nil {
		return nil, err
	}
	a.Synced = syncedInt == 1
	_ = json.Unmarshal([]byte(portsStr), &a.Ports)
	_ = json.Unmarshal([]byte(svcsStr), &a.Services)
	_ = json.Unmarshal([]byte(histStr), &a.HandleHistory)
	if a.Ports == nil {
		a.Ports = []int{}
	}
	if a.Services == nil {
		a.Services = []string{}
	}
	if a.HandleHistory == nil {
		a.HandleHistory = []model.AlertHandleRecord{}
	}
	return &a, nil
}

func (m *Manager) GetByID(id int64) (*model.Alert, error) {
	row := m.store.ReadDB.QueryRow("SELECT "+alertCols+" FROM alerts WHERE id = ?", id)
	return scanAlert(row)
}

func (m *Manager) List(f QueryFilter) ([]*model.Alert, int64, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize < 1 || f.PageSize > 200 {
		f.PageSize = 20
	}
	where := []string{"1=1"}
	var args []any
	if strings.TrimSpace(f.ProbeID) != "" {
		where = append(where, "probe_id = ?")
		args = append(args, strings.TrimSpace(f.ProbeID))
	}
	if f.AlertStatus != "" {
		where = append(where, "alert_status = ?")
		args = append(args, f.AlertStatus)
	}
	if f.AlertLevel != "" {
		where = append(where, "alert_level = ?")
		args = append(args, strings.ToUpper(f.AlertLevel))
	}
	if f.SourceIP != "" {
		where = append(where, "source_ip = ?")
		args = append(args, strings.TrimSpace(f.SourceIP))
	}
	if f.EventType != "" {
		where = append(where, "event_type = ?")
		args = append(args, f.EventType)
	}
	if f.StartTime != nil {
		where = append(where, "last_seen >= ?")
		args = append(args, f.StartTime.UTC())
	}
	if f.EndTime != nil {
		where = append(where, "last_seen <= ?")
		args = append(args, f.EndTime.UTC())
	}
	if f.Keyword != "" {
		kw := "%" + strings.TrimSpace(f.Keyword) + "%"
		where = append(where, "(title LIKE ? OR summary LIKE ? OR source_ip LIKE ? OR probe_name LIKE ? OR rule_name LIKE ? OR notes LIKE ?)")
		args = append(args, kw, kw, kw, kw, kw, kw)
	}
	clause := strings.Join(where, " AND ")

	var total int64
	if len(args) == 0 {
		total = m.store.GetCounter("alerts:all")
	} else if len(args) == 1 && strings.TrimSpace(f.ProbeID) != "" {
		total = m.store.GetCounter("alerts:probe:" + strings.TrimSpace(f.ProbeID))
	} else {
		if err := m.store.ReadDB.QueryRow("SELECT COUNT(1) FROM (SELECT 1 FROM alerts WHERE "+clause+" LIMIT 50000)", args...).Scan(&total); err != nil {
			return nil, 0, err
		}
	}

	qArgs := append([]any{}, args...)
	qArgs = append(qArgs, f.PageSize, (f.Page-1)*f.PageSize)
	query := fmt.Sprintf(`
SELECT %s FROM alerts
WHERE id IN (SELECT id FROM alerts WHERE %s ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?)
ORDER BY last_seen DESC, id DESC`, alertCols, clause)
	rows, err := m.store.ReadDB.Query(query, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*model.Alert, 0)
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

func (m *Manager) UpdateStatusAndNotes(id int64, status, note, operator string) (*model.Alert, error) {
	cur, err := m.GetByID(id)
	if err != nil {
		return nil, err
	}
	if status == "" {
		status = cur.AlertStatus
	}
	switch status {
	case model.AlertUnhandled, model.AlertProcessing, model.AlertResolved, model.AlertIgnored:
	default:
		return nil, fmt.Errorf("无效的告警状态: %s", status)
	}

	now := time.Now().UTC()
	hist := append(cur.HandleHistory, model.AlertHandleRecord{
		Operator:  operator,
		Status:    status,
		Note:      note,
		HandledAt: now,
	})
	histJSON, _ := json.Marshal(hist)
	newNotes := cur.Notes
	if note != "" {
		newNotes = note
	}

	m.store.WriteMu.Lock()
	_, err = m.store.WriteDB.Exec(`UPDATE alerts SET alert_status = ?, notes = ?, handle_history_json = ?, updated_at = ? WHERE id = ?`,
		status, newNotes, string(histJSON), now, id)
	m.store.WriteMu.Unlock()
	if err != nil {
		return nil, err
	}
	return m.GetByID(id)
}

func (m *Manager) ListRelatedEvents(alertID int64) ([]*model.Event, error) {
	rows, err := m.store.ReadDB.Query(`
SELECT e.event_id, e.probe_id, e.probe_name, e.event_type, e.event_level, e.source_ip, e.source_port, e.destination_ip, e.destination_port,
       e.protocol, e.service_name, e.timestamp, e.request_method, e.request_uri, e.request_summary, e.detection_rule, e.risk_score
FROM events e
JOIN alert_event_relations r ON r.event_id = e.event_id
WHERE r.alert_id = ?
ORDER BY e.timestamp DESC LIMIT 200`, alertID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*model.Event, 0)
	for rows.Next() {
		var ev model.Event
		if err := rows.Scan(
			&ev.EventID, &ev.ProbeID, &ev.ProbeName, &ev.EventType, &ev.EventLevel, &ev.SourceIP, &ev.SourcePort,
			&ev.DestinationIP, &ev.DestinationPort, &ev.Protocol, &ev.ServiceName,
			&ev.Timestamp, &ev.RequestMethod, &ev.RequestURI, &ev.RequestSummary, &ev.DetectionRule, &ev.RiskScore,
		); err != nil {
			return nil, err
		}
		out = append(out, &ev)
	}
	return out, rows.Err()
}

func (m *Manager) AggregateByField(field, probeID string) ([]map[string]any, error) {
	col := "alert_level"
	switch field {
	case "status":
		col = "alert_status"
	case "event_type":
		col = "event_type"
	case "source_ip":
		col = "source_ip"
	case "probe":
		col = "CASE WHEN probe_name != '' THEN probe_name ELSE probe_id END"
	}
	where := "1=1"
	var args []any
	if strings.TrimSpace(probeID) != "" {
		where = "probe_id = ?"
		args = append(args, strings.TrimSpace(probeID))
	}
	rows, err := m.store.ReadDB.Query(fmt.Sprintf("SELECT %s AS k, COUNT(1) FROM alerts WHERE %s GROUP BY k ORDER BY COUNT(1) DESC LIMIT 20", col, where), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var k sql.NullString
		var cnt int64
		if err := rows.Scan(&k, &cnt); err == nil {
			out = append(out, map[string]any{"key": k.String, "count": cnt})
		}
	}
	return out, nil
}

// ExportCSV exports up to 5,000 filtered alerts as UTF-8 BOM CSV with Excel formula-injection protection.
func (m *Manager) ExportCSV(f QueryFilter) ([]byte, error) {
	f.Page = 1
	where := []string{"1=1"}
	var args []any
	if strings.TrimSpace(f.ProbeID) != "" {
		where = append(where, "probe_id = ?")
		args = append(args, strings.TrimSpace(f.ProbeID))
	}
	if f.AlertStatus != "" {
		where = append(where, "alert_status = ?")
		args = append(args, f.AlertStatus)
	}
	if f.AlertLevel != "" {
		where = append(where, "alert_level = ?")
		args = append(args, strings.ToUpper(f.AlertLevel))
	}
	if f.SourceIP != "" {
		where = append(where, "source_ip = ?")
		args = append(args, strings.TrimSpace(f.SourceIP))
	}
	if f.EventType != "" {
		where = append(where, "event_type = ?")
		args = append(args, f.EventType)
	}
	if f.StartTime != nil {
		where = append(where, "last_seen >= ?")
		args = append(args, f.StartTime.UTC())
	}
	if f.EndTime != nil {
		where = append(where, "last_seen <= ?")
		args = append(args, f.EndTime.UTC())
	}
	if f.Keyword != "" {
		kw := "%" + strings.TrimSpace(f.Keyword) + "%"
		where = append(where, "(title LIKE ? OR summary LIKE ? OR source_ip LIKE ? OR probe_name LIKE ? OR rule_name LIKE ? OR notes LIKE ?)")
		args = append(args, kw, kw, kw, kw, kw, kw)
	}
	clause := strings.Join(where, " AND ")
	args = append(args, 5000)

	query := fmt.Sprintf(`
SELECT %s FROM alerts
WHERE id IN (SELECT id FROM alerts WHERE %s ORDER BY last_seen DESC, id DESC LIMIT ?)
ORDER BY last_seen DESC, id DESC`, alertCols, clause)
	rows, err := m.store.ReadDB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"alert_id", "probe_id", "probe_name", "last_seen", "alert_level", "alert_status",
		"title", "source_ip", "ports", "services", "event_count", "risk_score", "rule_name", "summary", "notes",
	})
	for rows.Next() {
		a, sErr := scanAlert(rows)
		if sErr != nil {
			continue
		}
		portStrs := make([]string, 0, len(a.Ports))
		for _, p := range a.Ports {
			portStrs = append(portStrs, strconv.Itoa(p))
		}
		if len(portStrs) == 0 && a.DestinationPort > 0 {
			portStrs = append(portStrs, strconv.Itoa(a.DestinationPort))
		}
		_ = w.Write([]string{
			strconv.FormatInt(a.ID, 10),
			crypto.SanitizeCSVCell(a.ProbeID),
			crypto.SanitizeCSVCell(a.ProbeName),
			a.LastSeen.Format(time.RFC3339),
			crypto.SanitizeCSVCell(a.AlertLevel),
			crypto.SanitizeCSVCell(a.AlertStatus),
			crypto.SanitizeCSVCell(a.Title),
			crypto.SanitizeCSVCell(a.SourceIP),
			strings.Join(portStrs, "|"),
			crypto.SanitizeCSVCell(strings.Join(a.Services, "|")),
			strconv.Itoa(a.EventCount),
			fmt.Sprintf("%.2f", a.RiskScore),
			crypto.SanitizeCSVCell(a.RuleName),
			crypto.SanitizeCSVCell(a.Summary),
			crypto.SanitizeCSVCell(a.Notes),
		})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func mergeInts(a, b []int) []int {
	seen := make(map[int]struct{})
	var out []int
	for _, v := range append(a, b...) {
		if v <= 0 {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func mergeStrings(a, b []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, v := range append(a, b...) {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}
