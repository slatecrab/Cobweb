package event

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"nettrap/internal/crypto"
	"nettrap/internal/model"
	"nettrap/internal/storage"
	"nettrap/internal/ws"
)

type EventHook func(ev *model.Event)
type WhitelistMatchFunc func(ip string) (matched bool, mode string, name string)

type Service struct {
	store     *storage.Store
	wsHub     *ws.Hub
	probeID   string
	probeName string
	probeIP   string

	queue   chan *model.Event
	flushCh chan chan struct{}
	dropped atomic.Int64

	wlMu      sync.RWMutex
	wlMatcher WhitelistMatchFunc

	hooksMu sync.RWMutex
	hooks   []EventHook

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewService(store *storage.Store, wsHub *ws.Hub) *Service {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		store:     store,
		wsHub:     wsHub,
		probeID:   "local",
		probeName: "本地探针",
		queue:     make(chan *model.Event, 16384),
		flushCh:   make(chan chan struct{}),
		cancel:    cancel,
	}
	s.wg.Add(1)
	go s.batchLoop(ctx)
	return s
}

func (s *Service) SetProbeIdentity(probeID, probeName, probeIP string) {
	if probeID != "" {
		s.probeID = probeID
	}
	if probeName != "" {
		s.probeName = probeName
	}
	s.probeIP = probeIP
}

func (s *Service) RegisterHook(h EventHook) {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	s.hooks = append(s.hooks, h)
}

func (s *Service) SetWhitelistMatcher(fn WhitelistMatchFunc) {
	s.wlMu.Lock()
	s.wlMatcher = fn
	s.wlMu.Unlock()
}

func (s *Service) applyWhitelist(ev *model.Event) (drop bool) {
	if ev == nil || ev.SourceIP == "" {
		return false
	}
	s.wlMu.RLock()
	fn := s.wlMatcher
	s.wlMu.RUnlock()
	if fn == nil {
		return false
	}
	matched, mode, name := fn(ev.SourceIP)
	if !matched {
		return false
	}
	if mode == model.WhitelistIgnore {
		return true
	}
	// mode == log_only: record as INFO log for audit, zero risk score, skip detection/alerting hooks
	ev.EventLevel = model.LevelInfo
	ev.RiskScore = 0
	ev.EventStatus = "whitelisted"
	tag := "whitelist:" + name
	hasTag := false
	for _, t := range ev.Tags {
		if t == tag {
			hasTag = true
			break
		}
	}
	if !hasTag {
		ev.Tags = append(ev.Tags, tag)
	}
	return false
}

func (s *Service) Ingest(ev *model.Event) {
	if ev == nil {
		return
	}
	if s.applyWhitelist(ev) {
		return
	}
	if ev.EventID == "" {
		ev.EventID = uuid.NewString()
	}
	if ev.ProbeID == "" {
		ev.ProbeID = s.probeID
	}
	if ev.ProbeName == "" {
		ev.ProbeName = s.probeName
	}
	if ev.ProbeIP == "" {
		ev.ProbeIP = s.probeIP
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.EventStatus == "" {
		ev.EventStatus = "recorded"
	}
	select {
	case s.queue <- ev:
	default:
		s.dropped.Add(1)
	}
}

// IngestBatchFromProbe writes a batch of events uploaded from a remote probe directly and runs server-side enrichment hooks.
func (s *Service) IngestBatchFromProbe(events []*model.Event) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	filtered := make([]*model.Event, 0, len(events))
	for _, ev := range events {
		if ev == nil {
			continue
		}
		if s.applyWhitelist(ev) {
			continue
		}
		ev.Synced = true
		if ev.EventStatus == "" {
			ev.EventStatus = "recorded"
		}
		filtered = append(filtered, ev)
	}
	if len(filtered) == 0 {
		return 0, nil
	}
	s.persistAndDispatch(filtered)
	return len(filtered), nil
}

func (s *Service) DroppedCount() int64 {
	return s.dropped.Load()
}

func (s *Service) Close() {
	s.cancel()
	s.wg.Wait()
}

func (s *Service) FlushNow() {
	done := make(chan struct{})
	select {
	case s.flushCh <- done:
		<-done
	case <-time.After(5 * time.Second):
	}
}

func (s *Service) drainQueue(batch []*model.Event) []*model.Event {
	for {
		select {
		case ev := <-s.queue:
			batch = append(batch, ev)
			if len(batch) >= 500 {
				s.persistAndDispatch(batch)
				batch = batch[:0]
			}
		default:
			if len(batch) > 0 {
				s.persistAndDispatch(batch)
				batch = batch[:0]
			}
			return batch
		}
	}
}

func (s *Service) batchLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	batch := make([]*model.Event, 0, 512)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		toSave := make([]*model.Event, len(batch))
		copy(toSave, batch)
		batch = batch[:0]
		s.persistAndDispatch(toSave)
	}

	for {
		select {
		case <-ctx.Done():
			batch = s.drainQueue(batch)
			return
		case done := <-s.flushCh:
			batch = s.drainQueue(batch)
			close(done)
		case ev := <-s.queue:
			batch = append(batch, ev)
			if len(batch) >= 400 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (s *Service) persistAndDispatch(batch []*model.Event) {
	s.hooksMu.RLock()
	hooks := append([]EventHook(nil), s.hooks...)
	s.hooksMu.RUnlock()

	for _, ev := range batch {
		if ev.EventStatus == "whitelisted" {
			// Skip detection, risk scoring & IP profile hooks for whitelisted log_only events
			continue
		}
		for _, h := range hooks {
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						slog.Error("event hook panic recovered", "panic", rec)
					}
				}()
				h(ev)
			}()
		}
	}

	inserted, err := s.insertBatch(batch)
	if err != nil {
		slog.Error("failed to batch insert events", "count", len(batch), "error", err)
		return
	}

	if s.wsHub != nil && inserted > 0 {
		// Cap WS broadcast burst to prevent UI flood during 10,000 pkt/s port scans
		limit := len(batch)
		if limit > 50 {
			limit = 50
		}
		for i := 0; i < limit; i++ {
			s.wsHub.Broadcast(ws.TopicEvents, batch[i])
		}
	}
}

func (s *Service) insertBatch(batch []*model.Event) (int64, error) {
	s.store.WriteMu.Lock()
	defer s.store.WriteMu.Unlock()

	tx, err := s.store.WriteDB.Begin()
	if err != nil {
		return 0, err
	}
	stmt, err := tx.Prepare(`
INSERT OR IGNORE INTO events(
    event_id, probe_id, probe_name, probe_ip,
    event_type, event_level, source_ip, source_port, destination_ip, destination_port,
    protocol, service_name, listener_id, timestamp, duration_ms, session_id,
    request_method, request_uri, query_string, user_agent, referer, hostname, headers_json,
    tls_version, tls_sni, tls_info_json, client_banner, command_type, auth_username, auth_attempts,
    status_code, body_size, request_summary, raw_data_summary, extra_json,
    detection_rule, risk_score, tags_json, event_status, synced
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	defer stmt.Close()

	var totalInserted int64
	probeCounts := make(map[string]int64)
	hourlyCounts := make(map[string]int64) // hour|probe_id -> count

	for _, ev := range batch {
		headersJSON, _ := json.Marshal(nonNilStrMap(ev.Headers))
		tlsJSON, _ := json.Marshal(nonNilAnyMap(ev.TLSInfo))
		extraJSON, _ := json.Marshal(nonNilAnyMap(ev.Extra))
		tagsJSON, _ := json.Marshal(nonNilSlice(ev.Tags))
		syncedInt := 0
		if ev.Synced {
			syncedInt = 1
		}
		pid := ev.ProbeID
		if pid == "" {
			pid = "local"
		}

		res, execErr := stmt.Exec(
			ev.EventID, pid, ev.ProbeName, ev.ProbeIP,
			ev.EventType, ev.EventLevel, ev.SourceIP, ev.SourcePort, ev.DestinationIP, ev.DestinationPort,
			ev.Protocol, ev.ServiceName, ev.ListenerID, ev.Timestamp.UTC(), ev.DurationMs, ev.SessionID,
			ev.RequestMethod, ev.RequestURI, ev.QueryString, ev.UserAgent, ev.Referer, ev.Hostname, string(headersJSON),
			ev.TLSVersion, ev.TLSSNI, string(tlsJSON), ev.ClientBanner, ev.CommandType, ev.AuthUsername, ev.AuthAttempts,
			ev.StatusCode, ev.BodySize, ev.RequestSummary, ev.RawDataSummary, string(extraJSON),
			ev.DetectionRule, ev.RiskScore, string(tagsJSON), ev.EventStatus, syncedInt,
		)
		if execErr != nil {
			_ = tx.Rollback()
			return 0, execErr
		}
		if n, _ := res.RowsAffected(); n > 0 {
			totalInserted += n
			probeCounts[pid] += n
			hb := ev.Timestamp.UTC().Format("2006-01-02 15:00")
			hourlyCounts[hb+"|"+pid] += n
		}
	}

	if totalInserted > 0 {
		s.store.AddCounterTx(tx, "events:all", totalInserted)
		for pid, cnt := range probeCounts {
			s.store.AddCounterTx(tx, "events:probe:"+pid, cnt)
		}
		for k, cnt := range hourlyCounts {
			parts := strings.SplitN(k, "|", 2)
			s.store.AddHourlyMetricTx(tx, parts[0], parts[1], cnt, 0)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return totalInserted, nil
}

// ListUnsynced fetches unsynced local events on a Probe using the partial index idx_events_unsynced.
func (s *Service) ListUnsynced(limit int) ([]*model.Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.store.ReadDB.Query("SELECT "+eventSelectCols+" FROM events WHERE synced = 0 ORDER BY timestamp ASC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*model.Event, 0, limit)
	for rows.Next() {
		ev, err := scanEventRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Service) MarkSynced(eventIDs []string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	placeholders := make([]string, len(eventIDs))
	args := make([]any, len(eventIDs))
	for i, id := range eventIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	s.store.WriteMu.Lock()
	_, err := s.store.WriteDB.Exec("UPDATE events SET synced = 1 WHERE event_id IN ("+strings.Join(placeholders, ",")+")", args...)
	s.store.WriteMu.Unlock()
	return err
}

type QueryFilter struct {
	Page            int
	PageSize        int
	SortBy          string
	SortOrder       string
	StartTime       *time.Time
	EndTime         *time.Time
	ProbeID         string
	SourceIP        string
	DestinationPort int
	ServiceName     string
	EventType       string
	EventLevel      string
	Keyword         string
	Tag             string
	Status          string
}

func isCounterFastPath(f QueryFilter) (bool, string) {
	if f.StartTime != nil || f.EndTime != nil || f.SourceIP != "" || f.DestinationPort > 0 ||
		f.ServiceName != "" || f.EventType != "" || f.EventLevel != "" ||
		f.Keyword != "" || f.Tag != "" || f.Status != "" {
		return false, ""
	}
	if strings.TrimSpace(f.ProbeID) == "" {
		return true, "events:all"
	}
	return true, "events:probe:" + strings.TrimSpace(f.ProbeID)
}

func buildWhere(f QueryFilter) (string, []any) {
	where := []string{"1=1"}
	var args []any
	if strings.TrimSpace(f.ProbeID) != "" {
		where = append(where, "probe_id = ?")
		args = append(args, strings.TrimSpace(f.ProbeID))
	}
	if f.StartTime != nil {
		where = append(where, "timestamp >= ?")
		args = append(args, f.StartTime.UTC())
	}
	if f.EndTime != nil {
		where = append(where, "timestamp <= ?")
		args = append(args, f.EndTime.UTC())
	}
	if f.SourceIP != "" {
		where = append(where, "source_ip = ?")
		args = append(args, strings.TrimSpace(f.SourceIP))
	}
	if f.DestinationPort > 0 {
		where = append(where, "destination_port = ?")
		args = append(args, f.DestinationPort)
	}
	if f.ServiceName != "" {
		where = append(where, "service_name = ?")
		args = append(args, strings.TrimSpace(f.ServiceName))
	}
	if f.EventType != "" {
		where = append(where, "event_type = ?")
		args = append(args, strings.TrimSpace(f.EventType))
	}
	if f.EventLevel != "" {
		where = append(where, "event_level = ?")
		args = append(args, strings.ToUpper(strings.TrimSpace(f.EventLevel)))
	}
	if f.Status != "" {
		where = append(where, "event_status = ?")
		args = append(args, strings.TrimSpace(f.Status))
	}
	if f.Tag != "" {
		where = append(where, "tags_json LIKE ?")
		args = append(args, "%"+strings.TrimSpace(f.Tag)+"%")
	}
	if f.Keyword != "" {
		kw := "%" + strings.TrimSpace(f.Keyword) + "%"
		where = append(where, "(request_summary LIKE ? OR raw_data_summary LIKE ? OR request_uri LIKE ? OR user_agent LIKE ? OR source_ip LIKE ? OR probe_name LIKE ? OR detection_rule LIKE ?)")
		args = append(args, kw, kw, kw, kw, kw, kw, kw)
	}
	return strings.Join(where, " AND "), args
}

const eventSelectCols = `
event_id, probe_id, probe_name, probe_ip,
event_type, event_level, source_ip, source_port, destination_ip, destination_port,
protocol, service_name, listener_id, timestamp, duration_ms, session_id,
request_method, request_uri, query_string, user_agent, referer, hostname, headers_json,
tls_version, tls_sni, tls_info_json, client_banner, command_type, auth_username, auth_attempts,
status_code, body_size, request_summary, raw_data_summary, extra_json,
detection_rule, risk_score, tags_json, event_status, synced`

func scanEventRow(scanner interface{ Scan(dest ...any) error }) (*model.Event, error) {
	var ev model.Event
	var headersStr, tlsStr, extraStr, tagsStr string
	var syncedInt int
	err := scanner.Scan(
		&ev.EventID, &ev.ProbeID, &ev.ProbeName, &ev.ProbeIP,
		&ev.EventType, &ev.EventLevel, &ev.SourceIP, &ev.SourcePort, &ev.DestinationIP, &ev.DestinationPort,
		&ev.Protocol, &ev.ServiceName, &ev.ListenerID, &ev.Timestamp, &ev.DurationMs, &ev.SessionID,
		&ev.RequestMethod, &ev.RequestURI, &ev.QueryString, &ev.UserAgent, &ev.Referer, &ev.Hostname, &headersStr,
		&ev.TLSVersion, &ev.TLSSNI, &tlsStr, &ev.ClientBanner, &ev.CommandType, &ev.AuthUsername, &ev.AuthAttempts,
		&ev.StatusCode, &ev.BodySize, &ev.RequestSummary, &ev.RawDataSummary, &extraStr,
		&ev.DetectionRule, &ev.RiskScore, &tagsStr, &ev.EventStatus, &syncedInt,
	)
	if err != nil {
		return nil, err
	}
	ev.Synced = syncedInt == 1
	_ = json.Unmarshal([]byte(headersStr), &ev.Headers)
	_ = json.Unmarshal([]byte(tlsStr), &ev.TLSInfo)
	_ = json.Unmarshal([]byte(extraStr), &ev.Extra)
	_ = json.Unmarshal([]byte(tagsStr), &ev.Tags)
	if ev.Tags == nil {
		ev.Tags = []string{}
	}
	return &ev, nil
}

func (s *Service) Query(f QueryFilter) ([]*model.Event, int64, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize < 1 {
		f.PageSize = 20
	}
	if f.PageSize > 500 {
		f.PageSize = 500
	}
	whereClause, args := buildWhere(f)

	var total int64
	if ok, counterKey := isCounterFastPath(f); ok {
		total = s.store.GetCounter(counterKey)
	} else {
		// Bounded subquery count prevents multi-million row full-table freezes on unindexed LIKE queries
		countSQL := fmt.Sprintf("SELECT COUNT(1) FROM (SELECT 1 FROM events WHERE %s LIMIT 100000)", whereClause)
		if err := s.store.ReadDB.QueryRow(countSQL, args...).Scan(&total); err != nil {
			return nil, 0, err
		}
	}

	sortCol := "timestamp"
	switch f.SortBy {
	case "risk_score", "destination_port", "source_ip", "event_level":
		sortCol = f.SortBy
	}
	sortDir := "DESC"
	if strings.EqualFold(f.SortOrder, "asc") {
		sortDir = "ASC"
	}

	qArgs := append([]any{}, args...)
	qArgs = append(qArgs, f.PageSize, (f.Page-1)*f.PageSize)

	// Deferred Join via rowid avoids sorting/copying large JSON payload columns during pagination
	query := fmt.Sprintf(`
SELECT %s FROM events
WHERE rowid IN (
    SELECT rowid FROM events WHERE %s ORDER BY %s %s LIMIT ? OFFSET ?
)
ORDER BY %s %s`, eventSelectCols, whereClause, sortCol, sortDir, sortCol, sortDir)

	rows, err := s.store.ReadDB.Query(query, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]*model.Event, 0, f.PageSize)
	for rows.Next() {
		ev, err := scanEventRow(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, ev)
	}
	return items, total, rows.Err()
}

func (s *Service) GetDetail(eventID string) (map[string]any, error) {
	row := s.store.ReadDB.QueryRow("SELECT "+eventSelectCols+" FROM events WHERE event_id = ?", eventID)
	ev, err := scanEventRow(row)
	if err != nil {
		return nil, err
	}

	alertRows, err := s.store.ReadDB.Query(`
SELECT a.id, a.probe_id, a.probe_name, a.title, a.alert_level, a.alert_status, a.created_at
FROM alerts a
JOIN alert_event_relations r ON r.alert_id = a.id
WHERE r.event_id = ? ORDER BY a.created_at DESC`, eventID)
	var relatedAlerts []map[string]any
	if err == nil {
		defer alertRows.Close()
		for alertRows.Next() {
			var id int64
			var pid, pname, title, lvl, st string
			var ct time.Time
			if err := alertRows.Scan(&id, &pid, &pname, &title, &lvl, &st, &ct); err == nil {
				relatedAlerts = append(relatedAlerts, map[string]any{
					"id": id, "probe_id": pid, "probe_name": pname,
					"title": title, "alert_level": lvl, "alert_status": st, "created_at": ct,
				})
			}
		}
	}
	if relatedAlerts == nil {
		relatedAlerts = []map[string]any{}
	}

	var ipSummary map[string]any
	var riskScore float64
	var riskLevel string
	var totalEvents int64
	if err := s.store.ReadDB.QueryRow(`SELECT current_risk_score, risk_level, total_events FROM ip_profiles WHERE source_ip = ?`, ev.SourceIP).
		Scan(&riskScore, &riskLevel, &totalEvents); err == nil {
		ipSummary = map[string]any{
			"source_ip":          ev.SourceIP,
			"current_risk_score": riskScore,
			"risk_level":         riskLevel,
			"total_events":       totalEvents,
		}
	}

	relRows, err := s.store.ReadDB.Query(`
SELECT event_id, probe_name, event_type, event_level, destination_port, service_name, request_summary, timestamp
FROM events WHERE source_ip = ? AND event_id != ? ORDER BY timestamp DESC LIMIT 10`, ev.SourceIP, ev.EventID)
	var relatedEvents []map[string]any
	if err == nil {
		defer relRows.Close()
		for relRows.Next() {
			var eid, pn, et, el, svc, sum string
			var port int
			var ts time.Time
			if err := relRows.Scan(&eid, &pn, &et, &el, &port, &svc, &sum, &ts); err == nil {
				relatedEvents = append(relatedEvents, map[string]any{
					"event_id": eid, "probe_name": pn, "event_type": et, "event_level": el,
					"destination_port": port, "service_name": svc, "request_summary": sum, "timestamp": ts,
				})
			}
		}
	}
	if relatedEvents == nil {
		relatedEvents = []map[string]any{}
	}

	return map[string]any{
		"event":          ev,
		"related_alerts": relatedAlerts,
		"ip_profile":     ipSummary,
		"related_events": relatedEvents,
	}, nil
}

type AggregateBucket struct {
	Key   string `json:"key"`
	Label string `json:"label,omitempty"`
	Count int64  `json:"count"`
}

func (s *Service) Aggregate(groupBy string, f QueryFilter, limit int) ([]AggregateBucket, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}

	// Fast path for probe aggregation when no extra filters are set
	if (groupBy == "probe" || groupBy == "probe_id") && f.SourceIP == "" && f.StartTime == nil && f.Keyword == "" {
		rows, err := s.store.ReadDB.Query(`
SELECT p.probe_id, p.probe_name, COALESCE(c.metric_val, 0) AS cnt
FROM probes p
LEFT JOIN stats_counters c ON c.metric_key = 'events:probe:' || p.probe_id
ORDER BY cnt DESC LIMIT ?`, limit)
		if err == nil {
			defer rows.Close()
			out := make([]AggregateBucket, 0)
			for rows.Next() {
				var b AggregateBucket
				if rows.Scan(&b.Key, &b.Label, &b.Count) == nil {
					if b.Label == "" {
						b.Label = b.Key
					}
					out = append(out, b)
				}
			}
			if len(out) > 0 {
				return out, nil
			}
		}
	}

	whereClause, args := buildWhere(f)

	if groupBy == "behavior" {
		bWhere := "1=1"
		var bArgs []any
		if f.ProbeID != "" {
			bWhere = "probe_id = ?"
			bArgs = append(bArgs, f.ProbeID)
		}
		bArgs = append(bArgs, limit)
		rows, err := s.store.ReadDB.Query(fmt.Sprintf(`
SELECT behavior_name, COUNT(1) AS cnt FROM behavior_events WHERE %s GROUP BY behavior_name ORDER BY cnt DESC LIMIT ?`, bWhere), bArgs...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := make([]AggregateBucket, 0)
		for rows.Next() {
			var b AggregateBucket
			if err := rows.Scan(&b.Key, &b.Count); err != nil {
				return nil, err
			}
			out = append(out, b)
		}
		return out, rows.Err()
	}

	// Bound aggregation scan to latest 200,000 matching rows so large databases stay snappy (<50ms)
	var expr string
	orderExpr := "cnt DESC"
	switch groupBy {
	case "probe", "probe_id":
		expr = "CASE WHEN probe_name != '' THEN probe_name ELSE probe_id END"
	case "ip", "source_ip":
		expr = "source_ip"
	case "port", "destination_port":
		expr = "CAST(destination_port AS TEXT)"
	case "service", "service_name":
		expr = "service_name"
	case "event_type", "type":
		expr = "event_type"
	case "event_level", "level":
		expr = "event_level"
	case "rule", "detection_rule":
		whereClause += " AND detection_rule != ''"
		expr = "detection_rule"
	case "time", "hour":
		expr = "strftime('%Y-%m-%d %H:00', timestamp)"
		orderExpr = "k ASC"
	default:
		expr = "event_type"
	}

	qArgs := append([]any{}, args...)
	qArgs = append(qArgs, limit)
	query := fmt.Sprintf(`
SELECT %s AS k, COUNT(1) AS cnt FROM (
    SELECT * FROM events WHERE %s ORDER BY timestamp DESC LIMIT 200000
) GROUP BY k ORDER BY %s LIMIT ?`, expr, whereClause, orderExpr)

	rows, err := s.store.ReadDB.Query(query, qArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AggregateBucket, 0)
	for rows.Next() {
		var b AggregateBucket
		var k sql.NullString
		if err := rows.Scan(&k, &b.Count); err != nil {
			return nil, err
		}
		b.Key = k.String
		out = append(out, b)
	}
	return out, rows.Err()
}

const MaxExportRows = 5000

func (s *Service) Export(format string, f QueryFilter) ([]byte, string, error) {
	taskID := uuid.NewString()
	now := time.Now().UTC()
	task := &model.BackgroundTask{
		ID:        taskID,
		TaskType:  "export",
		Status:    "running",
		Params:    map[string]any{"format": format, "probe_id": f.ProbeID, "source_ip": f.SourceIP, "event_type": f.EventType},
		Result:    map[string]any{},
		StartedAt: now,
	}
	_ = s.store.SaveBackgroundTask(task)

	f.Page = 1
	f.PageSize = MaxExportRows
	whereClause, args := buildWhere(f)
	qArgs := append([]any{}, args...)
	qArgs = append(qArgs, MaxExportRows)

	rows, err := s.store.ReadDB.Query(
		fmt.Sprintf("SELECT %s FROM events WHERE rowid IN (SELECT rowid FROM events WHERE %s ORDER BY timestamp DESC LIMIT ?) ORDER BY timestamp DESC", eventSelectCols, whereClause),
		qArgs...,
	)
	if err != nil {
		fin := time.Now().UTC()
		task.Status = "failed"
		task.ErrorMessage = err.Error()
		task.FinishedAt = &fin
		_ = s.store.SaveBackgroundTask(task)
		return nil, "", err
	}
	defer rows.Close()

	events := make([]*model.Event, 0, 256)
	for rows.Next() {
		ev, sErr := scanEventRow(rows)
		if sErr != nil {
			continue
		}
		events = append(events, ev)
	}

	var data []byte
	var contentType string
	if strings.EqualFold(format, "csv") {
		var buf bytes.Buffer
		buf.Write([]byte{0xEF, 0xBB, 0xBF})
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{
			"event_id", "probe_id", "probe_name", "timestamp", "event_type", "event_level",
			"source_ip", "source_port", "destination_ip", "destination_port", "protocol",
			"service_name", "request_method", "request_uri", "user_agent", "detection_rule", "risk_score", "request_summary",
		})
		for _, ev := range events {
			_ = w.Write([]string{
				crypto.SanitizeCSVCell(ev.EventID),
				crypto.SanitizeCSVCell(ev.ProbeID),
				crypto.SanitizeCSVCell(ev.ProbeName),
				ev.Timestamp.Format(time.RFC3339),
				crypto.SanitizeCSVCell(ev.EventType),
				crypto.SanitizeCSVCell(ev.EventLevel),
				crypto.SanitizeCSVCell(ev.SourceIP),
				strconv.Itoa(ev.SourcePort),
				crypto.SanitizeCSVCell(ev.DestinationIP),
				strconv.Itoa(ev.DestinationPort),
				crypto.SanitizeCSVCell(ev.Protocol),
				crypto.SanitizeCSVCell(ev.ServiceName),
				crypto.SanitizeCSVCell(ev.RequestMethod),
				crypto.SanitizeCSVCell(ev.RequestURI),
				crypto.SanitizeCSVCell(ev.UserAgent),
				crypto.SanitizeCSVCell(ev.DetectionRule),
				fmt.Sprintf("%.2f", ev.RiskScore),
				crypto.SanitizeCSVCell(ev.RequestSummary),
			})
		}
		w.Flush()
		data = buf.Bytes()
		contentType = "text/csv; charset=utf-8"
	} else {
		data, err = json.MarshalIndent(events, "", "  ")
		if err != nil {
			return nil, "", err
		}
		contentType = "application/json; charset=utf-8"
	}

	fin := time.Now().UTC()
	task.Status = "completed"
	task.Result = map[string]any{"exported_rows": len(events), "bytes": len(data)}
	task.FinishedAt = &fin
	_ = s.store.SaveBackgroundTask(task)

	return data, contentType, nil
}

func nonNilStrMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
