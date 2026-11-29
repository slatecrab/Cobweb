package timeline

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"nettrap/internal/model"
	"nettrap/internal/storage"
)

type Service struct {
	store *storage.Store
}

func NewService(store *storage.Store) *Service {
	return &Service{store: store}
}

func (s *Service) RecordEvent(ev *model.Event) {
	if ev == nil || ev.SourceIP == "" {
		return
	}
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	pid := ev.ProbeID
	if pid == "" {
		pid = "local"
	}
	s.store.WriteMu.Lock()
	_, _ = s.store.WriteDB.Exec(`
INSERT INTO timeline_relations(
    probe_id, probe_name, source_ip, entry_type, ref_id, event_type, event_level, destination_port,
    service_name, rule_name, summary, alert_id, event_count, occurred_at, end_at
) VALUES (?, ?, ?, 'event', ?, ?, ?, ?, ?, ?, ?, 0, 1, ?, ?)`,
		pid, ev.ProbeName, ev.SourceIP, ev.EventID, ev.EventType, ev.EventLevel, ev.DestinationPort,
		ev.ServiceName, ev.DetectionRule, ev.RequestSummary, ts.UTC(), ts.UTC())
	s.store.WriteMu.Unlock()
}

func (s *Service) RecordAlert(a *model.Alert) {
	if a == nil || a.SourceIP == "" {
		return
	}
	pid := a.ProbeID
	if pid == "" {
		pid = "local"
	}
	s.store.WriteMu.Lock()
	_, _ = s.store.WriteDB.Exec(`
INSERT INTO timeline_relations(
    probe_id, probe_name, source_ip, entry_type, ref_id, event_type, event_level, destination_port,
    service_name, rule_name, summary, alert_id, event_count, occurred_at, end_at
) VALUES (?, ?, ?, 'alert', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		pid, a.ProbeName, a.SourceIP, fmt.Sprintf("%d", a.ID), a.EventType, a.AlertLevel, a.DestinationPort,
		strings.Join(a.Services, ","), a.RuleName, a.Title+": "+a.Summary, a.ID, a.EventCount,
		a.FirstSeen.UTC(), a.LastSeen.UTC())
	_, _ = s.store.WriteDB.Exec(`
UPDATE timeline_relations SET alert_id = ?, rule_name = CASE WHEN rule_name = '' THEN ? ELSE rule_name END
WHERE entry_type = 'event' AND ref_id IN (SELECT event_id FROM alert_event_relations WHERE alert_id = ?)`,
		a.ID, a.RuleName, a.ID)
	s.store.WriteMu.Unlock()
}

type Filter struct {
	ProbeID         string
	SourceIP        string
	AlertID         int64
	EventType       string
	EventLevel      string
	DestinationPort int
	OnlyAlerted     bool
	StartTime       *time.Time
	EndTime         *time.Time
	Order           string
	FoldRepeated    bool
	Limit           int
}

func (s *Service) Query(f Filter) ([]model.TimelineItem, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 300
	}
	where := []string{"1=1"}
	var args []any

	if strings.TrimSpace(f.ProbeID) != "" {
		where = append(where, "probe_id = ?")
		args = append(args, strings.TrimSpace(f.ProbeID))
	}
	if f.SourceIP != "" {
		where = append(where, "source_ip = ?")
		args = append(args, strings.TrimSpace(f.SourceIP))
	}
	if f.AlertID > 0 {
		where = append(where, "(alert_id = ? OR (entry_type = 'event' AND ref_id IN (SELECT event_id FROM alert_event_relations WHERE alert_id = ?)))")
		args = append(args, f.AlertID, f.AlertID)
	}
	if f.EventType != "" {
		where = append(where, "event_type = ?")
		args = append(args, strings.TrimSpace(f.EventType))
	}
	if f.EventLevel != "" {
		where = append(where, "event_level = ?")
		args = append(args, strings.ToUpper(strings.TrimSpace(f.EventLevel)))
	}
	if f.DestinationPort > 0 {
		where = append(where, "destination_port = ?")
		args = append(args, f.DestinationPort)
	}
	if f.OnlyAlerted {
		where = append(where, "alert_id > 0")
	}
	if f.StartTime != nil {
		where = append(where, "occurred_at >= ?")
		args = append(args, f.StartTime.UTC())
	}
	if f.EndTime != nil {
		where = append(where, "occurred_at <= ?")
		args = append(args, f.EndTime.UTC())
	}

	dir := "DESC"
	if strings.EqualFold(f.Order, "asc") {
		dir = "ASC"
	}

	qArgs := append([]any{}, args...)
	qArgs = append(qArgs, f.Limit)
	rows, err := s.store.ReadDB.Query(`
SELECT id, probe_id, probe_name, source_ip, entry_type, ref_id, event_type, event_level, destination_port,
       service_name, rule_name, summary, alert_id, event_count, occurred_at, end_at
FROM timeline_relations
WHERE `+strings.Join(where, " AND ")+` ORDER BY occurred_at `+dir+`, id `+dir+` LIMIT ?`, qArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	raw := make([]model.TimelineItem, 0)
	for rows.Next() {
		var it model.TimelineItem
		if err := rows.Scan(
			&it.ID, &it.ProbeID, &it.ProbeName, &it.SourceIP, &it.EntryType, &it.RefID, &it.EventType, &it.EventLevel,
			&it.DestinationPort, &it.ServiceName, &it.RuleName, &it.Summary, &it.AlertID,
			&it.EventCount, &it.OccurredAt, &it.EndAt,
		); err != nil {
			return nil, err
		}
		raw = append(raw, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if !f.FoldRepeated || len(raw) < 3 {
		return raw, nil
	}
	return foldConsecutiveRepeats(raw), nil
}

func foldConsecutiveRepeats(items []model.TimelineItem) []model.TimelineItem {
	consumed := make([]bool, len(items))
	out := make([]model.TimelineItem, 0, len(items))

	for i := 0; i < len(items); i++ {
		if consumed[i] {
			continue
		}
		cur := items[i]
		if cur.EntryType != "event" {
			out = append(out, cur)
			continue
		}

		minTs := cur.OccurredAt
		maxTs := cur.EndAt
		childIDs := []string{cur.RefID}
		matchedIdx := []int{i}
		alertID := cur.AlertID

		for j := i + 1; j < len(items); j++ {
			if consumed[j] {
				continue
			}
			nxt := items[j]
			if nxt.EntryType != "event" {
				if nxt.SourceIP == cur.SourceIP {
					continue
				}
				break
			}
			if nxt.SourceIP != cur.SourceIP ||
				nxt.ProbeID != cur.ProbeID ||
				nxt.DestinationPort != cur.DestinationPort ||
				nxt.EventType != cur.EventType {
				break
			}
			tMin := minTs
			tMax := maxTs
			if nxt.OccurredAt.Before(tMin) {
				tMin = nxt.OccurredAt
			}
			if nxt.EndAt.After(tMax) {
				tMax = nxt.EndAt
			}
			if tMax.Sub(tMin) > 10*time.Minute {
				break
			}
			minTs = tMin
			maxTs = tMax
			childIDs = append(childIDs, nxt.RefID)
			matchedIdx = append(matchedIdx, j)
			if alertID == 0 && nxt.AlertID > 0 {
				alertID = nxt.AlertID
			}
		}

		if len(childIDs) >= 3 {
			for _, idx := range matchedIdx {
				consumed[idx] = true
			}
			folded := cur
			folded.Folded = true
			folded.EventCount = len(childIDs)
			folded.ChildEventIDs = childIDs
			folded.OccurredAt = minTs
			folded.EndAt = maxTs
			folded.AlertID = alertID
			folded.Summary = fmt.Sprintf("%s 连续高频事件 (%d 次访问端口 %d/%s)", cur.ServiceName, len(childIDs), cur.DestinationPort, cur.EventType)
			out = append(out, folded)
		} else {
			out = append(out, cur)
		}
	}
	return out
}

func (s *Service) GetEntryDetail(id int64) (map[string]any, error) {
	var it model.TimelineItem
	err := s.store.ReadDB.QueryRow(`
SELECT id, probe_id, probe_name, source_ip, entry_type, ref_id, event_type, event_level, destination_port,
       service_name, rule_name, summary, alert_id, event_count, occurred_at, end_at
FROM timeline_relations WHERE id = ?`, id).Scan(
		&it.ID, &it.ProbeID, &it.ProbeName, &it.SourceIP, &it.EntryType, &it.RefID, &it.EventType, &it.EventLevel,
		&it.DestinationPort, &it.ServiceName, &it.RuleName, &it.Summary, &it.AlertID,
		&it.EventCount, &it.OccurredAt, &it.EndAt,
	)
	if err != nil {
		return nil, err
	}

	winStart := it.OccurredAt.Add(-10 * time.Minute)
	winEnd := it.EndAt.Add(10 * time.Minute)
	rows, _ := s.store.ReadDB.Query(`
SELECT event_id, probe_id, probe_name, event_type, event_level, source_ip, source_port, destination_port, service_name,
       request_method, request_uri, request_summary, detection_rule, risk_score, timestamp
FROM events
WHERE source_ip = ? AND destination_port = ? AND timestamp >= ? AND timestamp <= ?
ORDER BY timestamp DESC LIMIT 200`, it.SourceIP, it.DestinationPort, winStart.UTC(), winEnd.UTC())
	events := make([]map[string]any, 0)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var eid, pid, pn, et, el, sip, svc, m, uri, sum, rule string
			var sport, dport int
			var rs float64
			var ts time.Time
			if rows.Scan(&eid, &pid, &pn, &et, &el, &sip, &sport, &dport, &svc, &m, &uri, &sum, &rule, &rs, &ts) == nil {
				events = append(events, map[string]any{
					"event_id": eid, "probe_id": pid, "probe_name": pn, "event_type": et, "event_level": el,
					"source_ip": sip, "source_port": sport, "destination_port": dport, "service_name": svc,
					"request_method": m, "request_uri": uri, "request_summary": sum,
					"detection_rule": rule, "risk_score": rs, "timestamp": ts,
				})
			}
		}
	}

	var behaviorDetail map[string]any
	if it.EntryType == "behavior" {
		var bName, desc, portsStr, svcsStr string
		if s.store.ReadDB.QueryRow(`SELECT behavior_name, description, ports_json, services_json FROM behavior_events WHERE id = ?`, it.RefID).
			Scan(&bName, &desc, &portsStr, &svcsStr) == nil {
			var ports []int
			var svcs []string
			_ = json.Unmarshal([]byte(portsStr), &ports)
			_ = json.Unmarshal([]byte(svcsStr), &svcs)
			behaviorDetail = map[string]any{"behavior_name": bName, "description": desc, "ports": ports, "services": svcs}
		}
	}

	return map[string]any{
		"item":            it,
		"expanded_events": events,
		"behavior":        behaviorDetail,
	}, nil
}
