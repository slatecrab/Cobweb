package task

import (
	"context"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"nettrap/internal/config"
	"nettrap/internal/model"
	"nettrap/internal/risk"
	"nettrap/internal/storage"
)

type CleanupRequest struct {
	Target     string `json:"target"` // all, events, alerts, audit_logs
	BeforeDays int    `json:"before_days"`
	ProbeID    string `json:"probe_id"`
}

type Scheduler struct {
	store   *storage.Store
	cfg     *config.Config
	riskEng *risk.Engine
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewScheduler(store *storage.Store, cfg *config.Config, riskEng *risk.Engine) *Scheduler {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Scheduler{
		store:   store,
		cfg:     cfg,
		riskEng: riskEng,
		cancel:  cancel,
	}
	s.wg.Add(1)
	go s.loop(ctx)
	return s
}

func (s *Scheduler) Close() {
	s.cancel()
	s.wg.Wait()
}

func (s *Scheduler) loop(ctx context.Context) {
	defer s.wg.Done()
	decayTicker := time.NewTicker(15 * time.Minute)
	rowCapTicker := time.NewTicker(3 * time.Minute)
	cleanupInterval := time.Duration(s.cfg.Retention.CleanupIntervalHours) * time.Hour
	if cleanupInterval <= 0 {
		cleanupInterval = 4 * time.Hour
	}
	cleanupTicker := time.NewTicker(cleanupInterval)
	defer decayTicker.Stop()
	defer rowCapTicker.Stop()
	defer cleanupTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-rowCapTicker.C:
			s.enforceEventRowCap()
		case <-decayTicker.C:
			if s.riskEng != nil {
				if cnt, err := s.riskEng.RunScheduledDecay(time.Now().UTC()); err != nil {
					slog.Warn("scheduled risk decay failed", "error", err)
				} else if cnt > 0 {
					slog.Info("scheduled risk decay completed", "updated_ips", cnt)
				}
			}
		case <-cleanupTicker.C:
			_, kv, _ := s.store.GetSettings()
			if kv["auto_cleanup_enabled"] == "false" {
				continue
			}
			_, _ = s.RunRetentionCleanup(CleanupRequest{Target: "all", BeforeDays: -1}, true)
		}
	}
}

// enforceEventRowCap prevents unbounded DB growth during massive scan floods by evicting oldest rows in non-blocking chunks.
func (s *Scheduler) enforceEventRowCap() {
	_, kv, _ := s.store.GetSettings()
	maxRows := s.cfg.Database.MaxEventsRows
	if v, err := strconv.ParseInt(kv["max_events_rows"], 10, 64); err == nil && v >= 10000 {
		maxRows = v
	}
	if maxRows <= 0 {
		return
	}
	cur := s.store.GetCounter("events:all")
	if cur <= maxRows {
		return
	}
	excess := cur - maxRows
	batch := s.cfg.Database.CleanupBatch
	if int64(batch) > excess {
		batch = int(excess)
	}
	deleted, err := s.store.DeleteInChunks("SELECT rowid FROM events ORDER BY timestamp ASC", nil, "events", batch)
	if err == nil && deleted > 0 {
		s.store.WriteMu.Lock()
		s.store.RefreshExactCountersLocked()
		_, _ = s.store.WriteDB.Exec(`PRAGMA wal_checkpoint(PASSIVE);`)
		s.store.WriteMu.Unlock()
		slog.Info("rolling max_events_rows eviction completed", "deleted", deleted, "max_rows", maxRows)
	}
}

// RunRetentionCleanup deletes expired records in small non-blocking batches so live queries & writes never freeze.
func (s *Scheduler) RunRetentionCleanup(req CleanupRequest, async bool) (*model.BackgroundTask, error) {
	if req.Target == "" {
		req.Target = "all"
	}
	now := time.Now().UTC()
	bt := &model.BackgroundTask{
		ID:        uuid.NewString(),
		TaskType:  "cleanup",
		Status:    "running",
		Params:    map[string]any{"target": req.Target, "before_days": req.BeforeDays, "probe_id": req.ProbeID},
		Result:    map[string]any{},
		StartedAt: now,
	}
	if err := s.store.SaveBackgroundTask(bt); err != nil {
		return nil, err
	}

	execFn := func() {
		_, kv, _ := s.store.GetSettings()
		eventDays := parseSettingInt(kv["retention_event_days"], s.cfg.Retention.EventDays)
		alertDays := parseSettingInt(kv["retention_alert_days"], s.cfg.Retention.AlertDays)
		auditDays := parseSettingInt(kv["retention_audit_days"], s.cfg.Retention.AuditDays)
		if req.BeforeDays >= 0 {
			eventDays = req.BeforeDays
			alertDays = req.BeforeDays
			auditDays = req.BeforeDays
		}
		batchSize := s.cfg.Database.CleanupBatch

		res := map[string]any{}
		var execErr error

		if req.Target == "all" || req.Target == "events" {
			cutoff := time.Now().UTC().Add(-time.Duration(eventDays) * 24 * time.Hour)
			if req.BeforeDays == 0 {
				cutoff = time.Now().UTC().Add(time.Minute)
			}
			sel := "SELECT rowid FROM events WHERE timestamp < ?"
			args := []any{cutoff}
			if req.ProbeID != "" {
				sel += " AND probe_id = ?"
				args = append(args, req.ProbeID)
			}
			n, err := s.store.DeleteInChunks(sel, args, "events", batchSize)
			if err != nil {
				execErr = err
			} else {
				res["deleted_events"] = n
				_, _ = s.store.DeleteInChunks("SELECT rowid FROM timeline_relations WHERE entry_type = 'event' AND occurred_at < ?", []any{cutoff}, "timeline_relations", batchSize)
			}
		}

		if execErr == nil && (req.Target == "all" || req.Target == "alerts") {
			cutoff := time.Now().UTC().Add(-time.Duration(alertDays) * 24 * time.Hour)
			if req.BeforeDays == 0 {
				cutoff = time.Now().UTC().Add(time.Minute)
			}
			sel := "SELECT rowid FROM alerts WHERE created_at < ?"
			args := []any{cutoff}
			if req.ProbeID != "" {
				sel += " AND probe_id = ?"
				args = append(args, req.ProbeID)
			}
			n, err := s.store.DeleteInChunks(sel, args, "alerts", batchSize)
			if err != nil {
				execErr = err
			} else {
				res["deleted_alerts"] = n
				_, _ = s.store.DeleteInChunks("SELECT rowid FROM behavior_events WHERE created_at < ?", []any{cutoff}, "behavior_events", batchSize)
				_, _ = s.store.DeleteInChunks("SELECT rowid FROM notification_logs WHERE created_at < ?", []any{cutoff}, "notification_logs", batchSize)
			}
		}

		if execErr == nil && (req.Target == "all" || req.Target == "audit_logs") {
			cutoff := time.Now().UTC().Add(-time.Duration(auditDays) * 24 * time.Hour)
			if req.BeforeDays == 0 {
				cutoff = time.Now().UTC().Add(time.Minute)
			}
			n, err := s.store.DeleteInChunks("SELECT rowid FROM audit_logs WHERE created_at < ?", []any{cutoff}, "audit_logs", batchSize)
			if err != nil {
				execErr = err
			} else {
				res["deleted_audit_logs"] = n
			}
		}

		s.store.WriteMu.Lock()
		s.store.RefreshExactCountersLocked()
		_, _ = s.store.WriteDB.Exec(`PRAGMA wal_checkpoint(PASSIVE);`)
		s.store.WriteMu.Unlock()

		fin := time.Now().UTC()
		bt.FinishedAt = &fin
		bt.Result = res
		if execErr != nil {
			bt.Status = "failed"
			bt.ErrorMessage = execErr.Error()
		} else {
			bt.Status = "completed"
		}
		_ = s.store.SaveBackgroundTask(bt)
	}

	if async {
		go execFn()
	} else {
		execFn()
	}
	return bt, nil
}

func parseSettingInt(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil && n >= 0 {
		return n
	}
	return def
}
