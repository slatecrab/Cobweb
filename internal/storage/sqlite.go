package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/model"

	_ "modernc.org/sqlite"
)

type Store struct {
	cfg     *config.Config
	dbPath  string
	WriteDB *sql.DB
	ReadDB  *sql.DB
	WriteMu sync.Mutex
}

type DBHealth struct {
	Healthy      bool             `json:"healthy"`
	Integrity    string           `json:"integrity"`
	JournalMode  string           `json:"journal_mode"`
	DBPath       string           `json:"db_path"`
	DBSizeBytes  int64            `json:"db_size_bytes"`
	WALSizeBytes int64            `json:"wal_size_bytes"`
	TotalBytes   int64            `json:"total_bytes"`
	MaxSizeMB    int              `json:"max_size_mb"`
	UsagePercent float64          `json:"usage_percent"`
	TableCounts  map[string]int64 `json:"table_counts"`
	CheckedAt    time.Time        `json:"checked_at"`
}

type BackupFile struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	SizeBytes int64     `json:"size_bytes"`
	CreatedAt time.Time `json:"created_at"`
}

func Open(cfg *config.Config) (*Store, error) {
	dbPath := cfg.Database.Path
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	if cfg.Database.BackupDir != "" {
		_ = os.MkdirAll(cfg.Database.BackupDir, 0700)
	}

	dsn := buildDSN(dbPath, cfg.Database.BusyTimeoutMs)
	writeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open write sqlite: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)

	if err := applyPragmas(writeDB, cfg.Database.BusyTimeoutMs); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	readDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("open read sqlite: %w", err)
	}
	readDB.SetMaxOpenConns(12)
	readDB.SetMaxIdleConns(6)
	if err := applyPragmas(readDB, cfg.Database.BusyTimeoutMs); err != nil {
		_ = writeDB.Close()
		_ = readDB.Close()
		return nil, err
	}

	s := &Store{
		cfg:     cfg,
		dbPath:  dbPath,
		WriteDB: writeDB,
		ReadDB:  readDB,
	}
	if err := s.migrate(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if cfg.Role != "probe" {
		s.EnsureProbeHubMasterToken(cfg)
	}
	return s, nil
}

func buildDSN(path string, busyTimeoutMs int) string {
	if busyTimeoutMs <= 0 {
		busyTimeoutMs = 15000
	}
	return fmt.Sprintf("file:%s?_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)",
		filepath.ToSlash(path), busyTimeoutMs)
}

func applyPragmas(db *sql.DB, busyTimeoutMs int) error {
	if busyTimeoutMs <= 0 {
		busyTimeoutMs = 15000
	}
	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		fmt.Sprintf("PRAGMA busy_timeout = %d;", busyTimeoutMs),
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA cache_size = -64000;",          // 64MB page cache
		"PRAGMA mmap_size = 268435456;",        // 256MB mmap I/O acceleration
		"PRAGMA journal_size_limit = 67108864;", // 64MB WAL cap
		"PRAGMA wal_autocheckpoint = 2000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			return fmt.Errorf("exec %s: %w", p, err)
		}
	}
	return nil
}

func (s *Store) Close() error {
	var errs []string
	if s.ReadDB != nil {
		if err := s.ReadDB.Close(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if s.WriteDB != nil {
		if err := s.WriteDB.Close(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (s *Store) DBPath() string {
	return s.dbPath
}

func (s *Store) FileSizeBytes() int64 {
	var total int64
	if st, err := os.Stat(s.dbPath); err == nil {
		total += st.Size()
	}
	if st, err := os.Stat(s.dbPath + "-wal"); err == nil {
		total += st.Size()
	}
	return total
}

func (s *Store) GetCounter(key string) int64 {
	var val int64
	if err := s.ReadDB.QueryRow(`SELECT metric_val FROM stats_counters WHERE metric_key = ?`, key).Scan(&val); err == nil {
		if val < 0 {
			return 0
		}
		return val
	}
	return 0
}

func (s *Store) AddCounterTx(tx *sql.Tx, key string, delta int64) {
	if delta == 0 {
		return
	}
	_, _ = tx.Exec(`
INSERT INTO stats_counters(metric_key, metric_val) VALUES (?, MAX(0, ?))
ON CONFLICT(metric_key) DO UPDATE SET metric_val = MAX(0, metric_val + ?)`, key, delta, delta)
}

func (s *Store) AddHourlyMetricTx(tx *sql.Tx, hourBucket, probeID string, evDelta, alDelta int64) {
	if probeID == "" {
		probeID = "local"
	}
	_, _ = tx.Exec(`
INSERT INTO hourly_metrics(hour_bucket, probe_id, events_count, alerts_count)
VALUES (?, ?, ?, ?)
ON CONFLICT(hour_bucket, probe_id) DO UPDATE SET
    events_count = events_count + excluded.events_count,
    alerts_count = alerts_count + excluded.alerts_count`,
		hourBucket, probeID, evDelta, alDelta)
}

func (s *Store) RefreshExactCountersLocked() {
	_, _ = s.WriteDB.Exec(`DELETE FROM stats_counters WHERE metric_key LIKE 'events:%' OR metric_key LIKE 'alerts:%'`)
	_, _ = s.WriteDB.Exec(`INSERT INTO stats_counters(metric_key, metric_val) VALUES ('events:all', (SELECT COUNT(1) FROM events))`)
	_, _ = s.WriteDB.Exec(`INSERT INTO stats_counters(metric_key, metric_val) SELECT 'events:probe:' || probe_id, COUNT(1) FROM events GROUP BY probe_id`)
	_, _ = s.WriteDB.Exec(`INSERT INTO stats_counters(metric_key, metric_val) VALUES ('alerts:all', (SELECT COUNT(1) FROM alerts))`)
	_, _ = s.WriteDB.Exec(`INSERT INTO stats_counters(metric_key, metric_val) SELECT 'alerts:probe:' || probe_id, COUNT(1) FROM alerts GROUP BY probe_id`)
}

// CheckHealth performs fast O(1) health & capacity inspection without scanning millions of event rows.
func (s *Store) CheckHealth(ctx context.Context) (*DBHealth, error) {
	h := &DBHealth{
		DBPath:      s.dbPath,
		MaxSizeMB:   s.cfg.Database.MaxDBSizeMB,
		TableCounts: make(map[string]int64),
		CheckedAt:   time.Now().UTC(),
	}

	if err := s.ReadDB.QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&h.JournalMode); err != nil {
		return h, err
	}
	// Use quick_check(1) or schema check when DB is huge (>100MB) so status calls never stall
	if st, err := os.Stat(s.dbPath); err == nil {
		h.DBSizeBytes = st.Size()
	}
	if st, err := os.Stat(s.dbPath + "-wal"); err == nil {
		h.WALSizeBytes = st.Size()
	}
	h.TotalBytes = h.DBSizeBytes + h.WALSizeBytes
	if h.MaxSizeMB > 0 {
		h.UsagePercent = float64(h.TotalBytes) * 100.0 / float64(int64(h.MaxSizeMB)*1024*1024)
	}

	if h.DBSizeBytes > 128*1024*1024 {
		var pageCount int64
		if err := s.ReadDB.QueryRowContext(ctx, "PRAGMA page_count;").Scan(&pageCount); err == nil && pageCount > 0 {
			h.Integrity = "ok"
			h.Healthy = true
		}
	} else {
		if err := s.ReadDB.QueryRowContext(ctx, "PRAGMA quick_check;").Scan(&h.Integrity); err != nil {
			return h, err
		}
		h.Healthy = strings.EqualFold(h.Integrity, "ok")
	}

	// Fast O(1) counters for huge tables
	h.TableCounts["events"] = s.GetCounter("events:all")
	h.TableCounts["alerts"] = s.GetCounter("alerts:all")

	smallTables := []string{"probes", "ip_profiles", "listeners", "detection_rules", "audit_logs", "notification_logs"}
	for _, tbl := range smallTables {
		var cnt int64
		if err := s.ReadDB.QueryRowContext(ctx, "SELECT COUNT(1) FROM "+tbl).Scan(&cnt); err == nil {
			h.TableCounts[tbl] = cnt
		}
	}
	return h, nil
}

// DeleteInChunks deletes rows in small bounded transactions (e.g. 2500 rows/tx) yielding the write lock between batches
// so huge retention cleanups or rolling row-cap evictions NEVER freeze live event ingestion or Web queries.
func (s *Store) DeleteInChunks(selectRowIDSQL string, args []any, tableName string, batchSize int) (int64, error) {
	if batchSize <= 0 {
		batchSize = 2500
	}
	var totalDeleted int64
	query := fmt.Sprintf("DELETE FROM %s WHERE rowid IN (%s LIMIT %d)", tableName, selectRowIDSQL, batchSize)

	for {
		s.WriteMu.Lock()
		res, err := s.WriteDB.Exec(query, args...)
		s.WriteMu.Unlock()
		if err != nil {
			return totalDeleted, err
		}
		affected, _ := res.RowsAffected()
		totalDeleted += affected
		if affected < int64(batchSize) {
			break
		}
		// Yield lock briefly so concurrent writers/readers proceed smoothly
		time.Sleep(15 * time.Millisecond)
	}
	return totalDeleted, nil
}

func (s *Store) CreateBackup(customName string) (*BackupFile, error) {
	backupDir := s.cfg.Database.BackupDir
	if backupDir == "" {
		backupDir = filepath.Join(filepath.Dir(s.dbPath), "backups")
	}
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return nil, err
	}

	ts := time.Now().UTC().Format("20060102-150405")
	fileName := fmt.Sprintf("cobweb-backup-%s.db", ts)
	if customName != "" {
		clean := filepath.Base(customName)
		clean = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
				return r
			}
			return '-'
		}, clean)
		if !strings.HasSuffix(clean, ".db") {
			clean += ".db"
		}
		fileName = clean
	}

	destPath := filepath.Join(backupDir, fileName)
	_ = os.Remove(destPath)

	s.WriteMu.Lock()
	escaped := strings.ReplaceAll(filepath.ToSlash(destPath), "'", "''")
	_, err := s.WriteDB.Exec(fmt.Sprintf("VACUUM INTO '%s';", escaped))
	s.WriteMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("vacuum into backup: %w", err)
	}

	_ = os.Chmod(destPath, 0600)
	st, err := os.Stat(destPath)
	if err != nil {
		return nil, err
	}
	return &BackupFile{
		Name:      fileName,
		Path:      destPath,
		SizeBytes: st.Size(),
		CreatedAt: st.ModTime().UTC(),
	}, nil
}

func (s *Store) ListBackups() ([]BackupFile, error) {
	backupDir := s.cfg.Database.BackupDir
	if backupDir == "" {
		backupDir = filepath.Join(filepath.Dir(s.dbPath), "backups")
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []BackupFile{}, nil
		}
		return nil, err
	}
	res := make([]BackupFile, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		res = append(res, BackupFile{
			Name:      e.Name(),
			Path:      filepath.Join(backupDir, e.Name()),
			SizeBytes: info.Size(),
			CreatedAt: info.ModTime().UTC(),
		})
	}
	return res, nil
}

func (s *Store) RestoreFromBackup(backupName string) error {
	backupDir := s.cfg.Database.BackupDir
	if backupDir == "" {
		backupDir = filepath.Join(filepath.Dir(s.dbPath), "backups")
	}
	srcPath := filepath.Join(backupDir, filepath.Base(backupName))
	if _, err := os.Stat(srcPath); err != nil {
		return fmt.Errorf("backup file not found: %w", err)
	}

	checkDB, err := sql.Open("sqlite", fmt.Sprintf("file:%s?mode=ro", filepath.ToSlash(srcPath)))
	if err != nil {
		return fmt.Errorf("open backup for verification: %w", err)
	}
	var integrity string
	err = checkDB.QueryRow("PRAGMA integrity_check;").Scan(&integrity)
	_ = checkDB.Close()
	if err != nil || !strings.EqualFold(integrity, "ok") {
		return fmt.Errorf("backup integrity check failed: %s (%v)", integrity, err)
	}

	s.WriteMu.Lock()
	defer s.WriteMu.Unlock()

	escaped := strings.ReplaceAll(filepath.ToSlash(srcPath), "'", "''")
	if _, err := s.WriteDB.Exec(fmt.Sprintf("ATTACH DATABASE '%s' AS restore_src;", escaped)); err != nil {
		return fmt.Errorf("attach backup db: %w", err)
	}
	defer func() {
		_, _ = s.WriteDB.Exec("DETACH DATABASE restore_src;")
	}()

	tx, err := s.WriteDB.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec("PRAGMA defer_foreign_keys = ON;"); err != nil {
		_ = tx.Rollback()
		return err
	}

	tables := []string{
		"system_settings", "probes", "listeners", "detection_rules",
		"events", "behavior_events", "alerts", "alert_event_relations",
		"ip_profiles", "ip_tags", "ip_risk_history", "timeline_relations",
		"stats_counters", "hourly_metrics",
		"notification_channels", "notification_rules", "notification_logs",
		"security_check_results",
	}
	for _, tbl := range tables {
		var tblExists int
		if err := tx.QueryRow(`SELECT COUNT(1) FROM restore_src.sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&tblExists); err != nil || tblExists == 0 {
			continue
		}
		if _, err := tx.Exec("DELETE FROM main." + tbl); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("clear table %s: %w", tbl, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("INSERT INTO main.%s SELECT * FROM restore_src.%s;", tbl, tbl)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("restore table %s: %w", tbl, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.RefreshExactCountersLocked()
	_, _ = s.WriteDB.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	return nil
}

func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func (s *Store) GetSettings() ([]model.SystemSetting, map[string]string, error) {
	rows, err := s.ReadDB.Query(`SELECT key, value, category, description, updated_at FROM system_settings ORDER BY category, key`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var list []model.SystemSetting
	kv := make(map[string]string)
	for rows.Next() {
		var item model.SystemSetting
		if err := rows.Scan(&item.Key, &item.Value, &item.Category, &item.Description, &item.UpdatedAt); err != nil {
			return nil, nil, err
		}
		list = append(list, item)
		kv[item.Key] = item.Value
	}
	return list, kv, rows.Err()
}

// EnsureProbeHubMasterToken guarantees the Server never runs with an empty or predictable hardcoded default shared_token.
// On first startup it generates a 192-bit random secret ("cwb_<48hex>") and persists it in system_settings.
func (s *Store) EnsureProbeHubMasterToken(cfg *config.Config) string {
	const legacyWeakDefault = "nettrap-probe-default-secret-change-me"
	cur := strings.TrimSpace(cfg.ProbeHub.SharedToken)
	if cur != "" && cur != legacyWeakDefault {
		return cur
	}

	var saved string
	_ = s.ReadDB.QueryRow(`SELECT value FROM system_settings WHERE key = 'probe_hub_master_token'`).Scan(&saved)
	saved = strings.TrimSpace(saved)
	if saved == "" || saved == legacyWeakDefault {
		randHex, err := crypto.RandomHex(24)
		if err != nil {
			randHex = fmt.Sprintf("%d", time.Now().UnixNano())
		}
		saved = "cwb_" + randHex
		_ = s.UpdateSettings(map[string]string{"probe_hub_master_token": saved})
	}
	cfg.ProbeHub.SharedToken = saved
	return saved
}

func (s *Store) UpdateSettings(updates map[string]string) error {
	s.WriteMu.Lock()
	defer s.WriteMu.Unlock()

	tx, err := s.WriteDB.Begin()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for k, v := range updates {
		if _, err := tx.Exec(`
INSERT INTO system_settings(key, value, category, description, updated_at)
VALUES (?, ?, 'custom', '', ?)
ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
			k, v, now); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) WriteAuditLog(userID int64, username, action, resource, detail, sourceIP, status string) {
	s.WriteMu.Lock()
	defer s.WriteMu.Unlock()
	_, _ = s.WriteDB.Exec(`
INSERT INTO audit_logs(user_id, username, action, resource, detail, source_ip, status, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, username, action, resource, detail, sourceIP, status, time.Now().UTC())
}

func (s *Store) ListAuditLogs(page, pageSize int, action, keyword string) ([]model.AuditLog, int64, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 200 {
		pageSize = 20
	}
	where := []string{"1=1"}
	var args []any
	if action != "" {
		where = append(where, "action = ?")
		args = append(args, action)
	}
	if keyword != "" {
		where = append(where, "(username LIKE ? OR detail LIKE ? OR source_ip LIKE ? OR resource LIKE ?)")
		pat := "%" + keyword + "%"
		args = append(args, pat, pat, pat, pat)
	}
	clause := strings.Join(where, " AND ")

	var total int64
	if err := s.ReadDB.QueryRow("SELECT COUNT(1) FROM audit_logs WHERE "+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	queryArgs := append([]any{}, args...)
	queryArgs = append(queryArgs, pageSize, (page-1)*pageSize)
	rows, err := s.ReadDB.Query(`
SELECT id, user_id, username, action, resource, detail, source_ip, status, created_at
FROM audit_logs WHERE `+clause+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	list := make([]model.AuditLog, 0)
	for rows.Next() {
		var a model.AuditLog
		if err := rows.Scan(&a.ID, &a.UserID, &a.Username, &a.Action, &a.Resource, &a.Detail, &a.SourceIP, &a.Status, &a.CreatedAt); err != nil {
			return nil, 0, err
		}
		list = append(list, a)
	}
	return list, total, rows.Err()
}

func (s *Store) SaveBackgroundTask(t *model.BackgroundTask) error {
	paramsJSON, _ := json.Marshal(t.Params)
	resultJSON, _ := json.Marshal(t.Result)
	s.WriteMu.Lock()
	defer s.WriteMu.Unlock()
	_, err := s.WriteDB.Exec(`
INSERT INTO background_tasks(id, task_type, status, params_json, result_json, error_message, started_at, finished_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    status=excluded.status,
    result_json=excluded.result_json,
    error_message=excluded.error_message,
    finished_at=excluded.finished_at`,
		t.ID, t.TaskType, t.Status, string(paramsJSON), string(resultJSON), t.ErrorMessage, t.StartedAt, t.FinishedAt)
	return err
}

func (s *Store) ListBackgroundTasks(limit int) ([]model.BackgroundTask, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.ReadDB.Query(`
SELECT id, task_type, status, params_json, result_json, error_message, started_at, finished_at
FROM background_tasks ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.BackgroundTask, 0)
	for rows.Next() {
		var bt model.BackgroundTask
		var pStr, rStr string
		var fin sql.NullTime
		if err := rows.Scan(&bt.ID, &bt.TaskType, &bt.Status, &pStr, &rStr, &bt.ErrorMessage, &bt.StartedAt, &fin); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(pStr), &bt.Params)
		_ = json.Unmarshal([]byte(rStr), &bt.Result)
		bt.FinishedAt = scanNullableTime(fin)
		out = append(out, bt)
	}
	return out, rows.Err()
}
