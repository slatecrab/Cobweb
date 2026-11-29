package probe

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/listener"
	"nettrap/internal/model"
	"nettrap/internal/storage"
	"nettrap/internal/whitelist"
)

// Hub runs on Server (default TCP port 50006, TLS + SHA-256 Cert Pinning) to authenticate probes,
// track heartbeats, alert on offline probes, sync rules/whitelists, and ingest batched probe telemetry.
type Hub struct {
	cfg      *config.Config
	store    *storage.Store
	evSvc    *event.Service
	alertMgr *alert.Manager
	detEng   *detector.Engine
	wlMgr    *whitelist.Manager

	tlsCertPath    string
	tlsKeyPath     string
	tlsFingerprint string
	tlsCfg         *tls.Config

	httpSrv *http.Server
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewHub(cfg *config.Config, store *storage.Store, evSvc *event.Service, alertMgr *alert.Manager, detEng *detector.Engine) *Hub {
	ctx, cancel := context.WithCancel(context.Background())
	h := &Hub{
		cfg:      cfg,
		store:    store,
		evSvc:    evSvc,
		alertMgr: alertMgr,
		detEng:   detEng,
		cancel:   cancel,
	}
	h.initAutoTLS()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /probe/v1/register", h.requireToken(h.handleRegister))
	mux.HandleFunc("POST /probe/v1/heartbeat", h.requireToken(h.handleHeartbeat))
	mux.HandleFunc("POST /probe/v1/ingest", h.requireToken(h.handleIngest))
	mux.HandleFunc("GET /probe/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	addr := fmt.Sprintf("%s:%d", cfg.ProbeHub.BindIP, cfg.ProbeHub.Port)
	h.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	h.wg.Add(1)
	go h.monitorOfflineLoop(ctx)
	return h
}

func (h *Hub) initAutoTLS() {
	certPath := strings.TrimSpace(h.cfg.ProbeHub.TLSCertFile)
	keyPath := strings.TrimSpace(h.cfg.ProbeHub.TLSKeyFile)
	var fp string
	if certPath != "" && keyPath != "" {
		fp, _ = crypto.CertFingerprint(certPath)
	} else {
		certDir := strings.TrimSpace(h.cfg.Honeypot.CertDir)
		if certDir == "" {
			certDir = filepath.Join(filepath.Dir(h.cfg.Database.Path), "certs")
		}
		var err error
		certPath, keyPath, fp, err = crypto.EnsureServerTLSCert(certDir)
		if err != nil {
			slog.Warn("failed to generate auto TLS cert for probe hub", "error", err)
			return
		}
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		slog.Warn("failed to load probe hub TLS keypair", "error", err)
		return
	}
	h.tlsCertPath = certPath
	h.tlsKeyPath = keyPath
	h.tlsFingerprint = fp
	h.tlsCfg = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pair},
	}
}

func (h *Hub) SetWhitelistManager(wl *whitelist.Manager) {
	h.wlMgr = wl
}

func (h *Hub) TLSFingerprint() string {
	return h.tlsFingerprint
}

func (h *Hub) TLSConfig() *tls.Config {
	return h.tlsCfg
}

func (h *Hub) TLSCertPaths() (string, string) {
	return h.tlsCertPath, h.tlsKeyPath
}

func (h *Hub) Addr() string {
	return h.httpSrv.Addr
}

func (h *Hub) Bind() (net.Listener, error) {
	lc := net.ListenConfig{KeepAlive: 20 * time.Second}
	ln, err := lc.Listen(context.Background(), "tcp", h.httpSrv.Addr)
	if err != nil {
		return nil, err
	}
	if h.cfg.ProbeHub.TLSEnabled && h.tlsCfg != nil {
		slog.Info("probe heartbeat & telemetry hub listening (TLS + SHA-256 Pinning)",
			"addr", h.httpSrv.Addr, "tls_fingerprint", h.tlsFingerprint)
		return tls.NewListener(ln, h.tlsCfg), nil
	}
	slog.Info("probe heartbeat & telemetry hub listening (plain HTTP)", "addr", h.httpSrv.Addr)
	return ln, nil
}

func (h *Hub) Serve(ln net.Listener) error {
	return h.httpSrv.Serve(ln)
}

func (h *Hub) ListenAndServe() error {
	ln, err := h.Bind()
	if err != nil {
		return err
	}
	return h.httpSrv.Serve(ln)
}

func (h *Hub) Shutdown(ctx context.Context) error {
	h.cancel()
	err := h.httpSrv.Shutdown(ctx)
	h.wg.Wait()
	return err
}

func (h *Hub) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimSpace(r.Header.Get(TokenHeader))
		if !h.ValidateProbeToken(got) {
			http.Error(w, `{"error":"invalid or revoked probe token"}`, http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func decodeBody(r *http.Request, dst any) error {
	var reader io.Reader = http.MaxBytesReader(nil, r.Body, 16<<20) // 16MB max batch
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return err
		}
		defer gz.Close()
		reader = gz
	}
	return json.NewDecoder(reader).Decode(dst)
}

func writeProbeJSON(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(data)
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func (h *Hub) currentRulesAndHash() ([]model.DetectionRule, string) {
	if h.detEng == nil {
		return nil, ""
	}
	rules, err := h.detEng.ListRules()
	if err != nil {
		return nil, ""
	}
	raw, _ := json.Marshal(rules)
	return rules, crypto.SHA256Hex(string(raw))[:16]
}

func (h *Hub) currentWhitelistAndHash() ([]model.WhitelistEntry, string) {
	if h.wlMgr == nil {
		return nil, ""
	}
	return h.wlMgr.ListAndHash()
}

func (h *Hub) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.ProbeID) == "" {
		http.Error(w, `{"error":"invalid register payload"}`, http.StatusBadRequest)
		return
	}
	ip := strings.TrimSpace(req.IPAddress)
	if ip == "" {
		ip = remoteHost(r)
	}
	if req.ProbeName == "" {
		req.ProbeName = req.Hostname
	}
	now := time.Now().UTC()

	runningCnt := 0
	for _, l := range req.Listeners {
		if l.Status == model.ListenerRunning {
			runningCnt++
		}
	}

	h.store.WriteMu.Lock()
	_, _ = h.store.WriteDB.Exec(`
INSERT INTO probes(
    probe_id, probe_name, hostname, ip_address, region, os, arch, version, status,
    running_listeners, total_listeners, last_heartbeat_at, registered_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, ?, ?, ?, ?)
ON CONFLICT(probe_id) DO UPDATE SET
    probe_name=excluded.probe_name, hostname=excluded.hostname, ip_address=excluded.ip_address,
    region=CASE WHEN excluded.region != '' THEN excluded.region ELSE probes.region END,
    os=excluded.os, arch=excluded.arch, version=excluded.version, status='online',
    running_listeners=excluded.running_listeners, total_listeners=excluded.total_listeners,
    last_heartbeat_at=excluded.last_heartbeat_at, updated_at=excluded.updated_at`,
		req.ProbeID, req.ProbeName, req.Hostname, ip, req.Region, req.OS, req.Arch, req.Version,
		runningCnt, len(req.Listeners), now, now, now)

	// Sync probe's listeners if Server doesn't have any rows for this probe yet
	var existingListeners int
	_ = h.store.WriteDB.QueryRow(`SELECT COUNT(1) FROM listeners WHERE probe_id = ?`, req.ProbeID).Scan(&existingListeners)
	if existingListeners == 0 && len(req.Listeners) > 0 {
		for _, l := range req.Listeners {
			en := 0
			if l.Enabled {
				en = 1
			}
			auto := 0
			if l.AutoStart {
				auto = 1
			}
			_, _ = h.store.WriteDB.Exec(`
INSERT OR IGNORE INTO listeners(probe_id, probe_name, name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy, status, last_error, started_at, total_connections, total_events, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				req.ProbeID, req.ProbeName, l.Name, l.BindIP, l.Port, l.Protocol, l.ServiceName,
				en, auto, l.Banner, l.SimulationPolicy, l.Status, l.LastError, l.StartedAt,
				l.TotalConnections, l.TotalEvents, now, now)
		}
	}
	h.store.WriteMu.Unlock()

	authListeners := h.loadProbeListeners(req.ProbeID)
	rules, rHash := h.currentRulesAndHash()
	wl, wlHash := h.currentWhitelistAndHash()
	webPages, wpHash := listener.LoadWebPagesForProbeSync(h.store, req.ProbeID)
	writeProbeJSON(w, RegisterResponse{
		Accepted:      true,
		RulesHash:     rHash,
		Rules:         rules,
		WhitelistHash: wlHash,
		Whitelist:     wl,
		WebPageHash:   wpHash,
		WebPages:      webPages,
		Listeners:     authListeners,
	})
}

func (h *Hub) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req HeartbeatRequest
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.ProbeID) == "" {
		http.Error(w, `{"error":"invalid heartbeat"}`, http.StatusBadRequest)
		return
	}
	ip := strings.TrimSpace(req.IPAddress)
	if ip == "" {
		ip = remoteHost(r)
	}
	now := time.Now().UTC()
	runningCnt := 0
	for _, l := range req.Listeners {
		if l.Status == model.ListenerRunning {
			runningCnt++
		}
	}

	h.store.WriteMu.Lock()
	_, _ = h.store.WriteDB.Exec(`
INSERT INTO probes(
    probe_id, probe_name, hostname, ip_address, region, os, arch, version, status,
    uptime_seconds, goroutines, memory_alloc_mb, db_size_bytes,
    running_listeners, total_listeners, local_events, local_alerts,
    last_heartbeat_at, registered_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(probe_id) DO UPDATE SET
    probe_name=excluded.probe_name,
    hostname=excluded.hostname,
    ip_address=excluded.ip_address,
    region=CASE WHEN excluded.region != '' THEN excluded.region ELSE probes.region END,
    os=excluded.os, arch=excluded.arch, version=excluded.version,
    status='online',
    uptime_seconds=excluded.uptime_seconds,
    goroutines=excluded.goroutines,
    memory_alloc_mb=excluded.memory_alloc_mb,
    db_size_bytes=excluded.db_size_bytes,
    running_listeners=excluded.running_listeners,
    total_listeners=excluded.total_listeners,
    local_events=excluded.local_events,
    local_alerts=excluded.local_alerts,
    last_heartbeat_at=excluded.last_heartbeat_at,
    updated_at=excluded.updated_at`,
		req.ProbeID, req.ProbeName, req.Hostname, ip, req.Region, req.OS, req.Arch, req.Version,
		req.UptimeSeconds, req.Goroutines, req.MemoryAllocMB, req.DBSizeBytes,
		runningCnt, len(req.Listeners), req.LocalEvents, req.LocalAlerts,
		now, now, now)

	// Refresh live listener runtime status from probe heartbeat
	for _, l := range req.Listeners {
		en := 0
		if l.Enabled {
			en = 1
		}
		auto := 0
		if l.AutoStart {
			auto = 1
		}
		res, _ := h.store.WriteDB.Exec(`
UPDATE listeners SET probe_name=?, status=?, last_error=?, started_at=?, total_connections=?, total_events=?, updated_at=?
WHERE probe_id=? AND port=?`,
			req.ProbeName, l.Status, l.LastError, l.StartedAt, l.TotalConnections, l.TotalEvents, now, req.ProbeID, l.Port)
		if n, _ := res.RowsAffected(); n == 0 {
			_, _ = h.store.WriteDB.Exec(`
INSERT OR IGNORE INTO listeners(probe_id, probe_name, name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy, status, last_error, started_at, total_connections, total_events, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				req.ProbeID, req.ProbeName, l.Name, l.BindIP, l.Port, l.Protocol, l.ServiceName,
				en, auto, l.Banner, l.SimulationPolicy, l.Status, l.LastError, l.StartedAt,
				l.TotalConnections, l.TotalEvents, now, now)
		}
	}

	// Pop pending commands for this probe
	cmdRows, err := h.store.WriteDB.Query(`
SELECT id, probe_id, command_type, payload_json, created_at
FROM probe_commands WHERE probe_id = ? AND status = 'pending' ORDER BY id ASC LIMIT 50`, req.ProbeID)
	var cmds []model.ProbeCommand
	var cmdIDs []int64
	if err == nil {
		for cmdRows.Next() {
			var c model.ProbeCommand
			var pStr string
			if cmdRows.Scan(&c.ID, &c.ProbeID, &c.CommandType, &pStr, &c.CreatedAt) == nil {
				_ = json.Unmarshal([]byte(pStr), &c.Payload)
				c.Status = "delivered"
				cmds = append(cmds, c)
				cmdIDs = append(cmdIDs, c.ID)
			}
		}
		_ = cmdRows.Close()
	}
	for _, cid := range cmdIDs {
		_, _ = h.store.WriteDB.Exec(`UPDATE probe_commands SET status = 'delivered', delivered_at = ? WHERE id = ?`, now, cid)
	}
	h.store.WriteMu.Unlock()

	rules, rHash := h.currentRulesAndHash()
	wl, wlHash := h.currentWhitelistAndHash()
	webPages, wpHash := listener.LoadWebPagesForProbeSync(h.store, req.ProbeID)
	resp := HeartbeatResponse{
		ServerTime:    now.Format(time.RFC3339),
		Commands:      cmds,
		RulesHash:     rHash,
		WhitelistHash: wlHash,
		WebPageHash:   wpHash,
	}
	if req.RulesHash != rHash {
		resp.Rules = rules
	}
	if req.WhitelistHash != wlHash {
		resp.Whitelist = wl
	}
	if req.WebPageHash != wpHash {
		resp.WebPagesSync = true
		resp.WebPages = webPages
	}
	writeProbeJSON(w, resp)
}

func (h *Hub) handleIngest(w http.ResponseWriter, r *http.Request) {
	var req TelemetryBatchRequest
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.ProbeID) == "" {
		http.Error(w, `{"error":"invalid telemetry batch"}`, http.StatusBadRequest)
		return
	}
	ip := req.ProbeIP
	if ip == "" {
		ip = remoteHost(r)
	}

	ackEvents := make([]string, 0, len(req.Events))
	for _, ev := range req.Events {
		if ev == nil || ev.EventID == "" {
			continue
		}
		ev.ProbeID = req.ProbeID
		if ev.ProbeName == "" {
			ev.ProbeName = req.ProbeName
		}
		if ev.ProbeIP == "" {
			ev.ProbeIP = ip
		}
		ackEvents = append(ackEvents, ev.EventID)
	}
	if h.evSvc != nil && len(req.Events) > 0 {
		_, _ = h.evSvc.IngestBatchFromProbe(req.Events)
	}

	ackAlerts := make([]string, 0, len(req.Alerts))
	if h.alertMgr != nil {
		for _, al := range req.Alerts {
			if al == nil || al.AlertUID == "" {
				continue
			}
			if h.wlMgr != nil {
				if matched, _, _ := h.wlMgr.Match(al.SourceIP); matched {
					ackAlerts = append(ackAlerts, al.AlertUID)
					continue
				}
			}
			al.ProbeID = req.ProbeID
			if al.ProbeName == "" {
				al.ProbeName = req.ProbeName
			}
			if al.ProbeIP == "" {
				al.ProbeIP = ip
			}
			if _, err := h.alertMgr.UpsertFromProbe(al); err == nil {
				ackAlerts = append(ackAlerts, al.AlertUID)
			}
		}
	}

	writeProbeJSON(w, TelemetryBatchResponse{
		AckEventIDs:  ackEvents,
		AckAlertUIDs: ackAlerts,
	})
}

func (h *Hub) monitorOfflineLoop(ctx context.Context) {
	defer h.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.CheckOfflineProbesOnce()
		}
	}
}

// CheckOfflineProbesOnce detects probes whose heartbeat timed out, marks them offline,
// and triggers a high-priority "探针节点离线失联告警" (with 10-minute cooldown deduplication)
// pushed automatically to DingTalk / Feishu / Webhook channels.
func (h *Hub) CheckOfflineProbesOnce() int {
	offlineSec := h.cfg.ProbeHub.OfflineSeconds
	if offlineSec <= 0 {
		offlineSec = 35
	}
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(offlineSec) * time.Second)

	type deadProbe struct {
		probeID   string
		probeName string
		hostname  string
		ipAddress string
		region    string
		lastHB    time.Time
	}
	rows, err := h.store.ReadDB.Query(`
SELECT probe_id, probe_name, hostname, ip_address, region, last_heartbeat_at
FROM probes WHERE status = 'online' AND last_heartbeat_at < ?`, cutoff)
	if err != nil {
		return 0
	}
	var timedOut []deadProbe
	for rows.Next() {
		var dp deadProbe
		if rows.Scan(&dp.probeID, &dp.probeName, &dp.hostname, &dp.ipAddress, &dp.region, &dp.lastHB) == nil {
			timedOut = append(timedOut, dp)
		}
	}
	_ = rows.Close()
	if len(timedOut) == 0 {
		return 0
	}

	h.store.WriteMu.Lock()
	for _, dp := range timedOut {
		_, _ = h.store.WriteDB.Exec(`UPDATE probes SET status = 'offline', updated_at = ? WHERE probe_id = ? AND status = 'online'`, now, dp.probeID)
	}
	h.store.WriteMu.Unlock()

	_, kv, _ := h.store.GetSettings()
	alertEnabled := kv["probe_offline_alert_enabled"] != "false"
	if alertEnabled && h.alertMgr != nil {
		for _, dp := range timedOut {
			srcIP := strings.TrimSpace(dp.ipAddress)
			if srcIP == "" {
				srcIP = "0.0.0.0"
			}
			regionLabel := dp.region
			if regionLabel == "" {
				regionLabel = "默认防区"
			}
			summary := fmt.Sprintf(
				"Cobweb 蛛网探针节点 [%s] (ID: %s, 主机: %s, IP: %s, 防区: %s) 已超过 %d 秒未上报心跳（最后心跳: %s），请立即排查宿主机死机、网络中断或探针服务被恶意终止！",
				dp.probeName, dp.probeID, dp.hostname, srcIP, regionLabel, offlineSec, dp.lastHB.Format("2006-01-02 15:04:05 UTC"),
			)
			_, _, _ = h.alertMgr.CreateOrAggregate(alert.TriggerInput{
				ProbeID:         dp.probeID,
				ProbeName:       dp.probeName,
				ProbeIP:         srcIP,
				Title:           fmt.Sprintf("探针节点失联离线告警 [%s]", dp.probeName),
				Level:           model.LevelHigh,
				SourceIP:        srcIP,
				DestinationIP:   srcIP,
				DestinationPort: h.cfg.ProbeHub.Port,
				Ports:           []int{h.cfg.ProbeHub.Port},
				Services:        []string{"Probe-Heartbeat"},
				EventType:       model.EventProbeOffline,
				RuleName:        "探针节点心跳失联监测",
				RiskScore:       45,
				Summary:         summary,
				CooldownSeconds: 600,
				Aggregate:       true,
			})
		}
	}
	return len(timedOut)
}

func (h *Hub) EnqueueCommand(probeID, cmdType string, payload map[string]any) error {
	if strings.TrimSpace(probeID) == "" {
		return errors.New("probe_id is required")
	}
	pJSON, _ := json.Marshal(payload)
	h.store.WriteMu.Lock()
	_, err := h.store.WriteDB.Exec(`
INSERT INTO probe_commands(probe_id, command_type, payload_json, status, created_at)
VALUES (?, ?, ?, 'pending', ?)`, strings.TrimSpace(probeID), cmdType, string(pJSON), time.Now().UTC())
	h.store.WriteMu.Unlock()
	return err
}

func (h *Hub) ListProbes() ([]model.ProbeNode, error) {
	rows, err := h.store.ReadDB.Query(`
SELECT probe_id, probe_name, hostname, ip_address, region, os, arch, version, status,
       uptime_seconds, goroutines, memory_alloc_mb, db_size_bytes,
       running_listeners, total_listeners, local_events, local_alerts,
       last_heartbeat_at, registered_at, updated_at
FROM probes ORDER BY status DESC, last_heartbeat_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	offlineCutoff := time.Now().UTC().Add(-time.Duration(h.cfg.ProbeHub.OfflineSeconds) * time.Second)
	out := make([]model.ProbeNode, 0)
	for rows.Next() {
		var p model.ProbeNode
		if err := rows.Scan(
			&p.ProbeID, &p.ProbeName, &p.Hostname, &p.IPAddress, &p.Region, &p.OS, &p.Arch, &p.Version, &p.Status,
			&p.UptimeSeconds, &p.Goroutines, &p.MemoryAllocMB, &p.DBSizeBytes,
			&p.RunningListeners, &p.TotalListeners, &p.LocalEvents, &p.LocalAlerts,
			&p.LastHeartbeatAt, &p.RegisteredAt, &p.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if p.LastHeartbeatAt.Before(offlineCutoff) {
			p.Status = model.ProbeOffline
		}
		p.ServerEvents = h.store.GetCounter("events:probe:" + p.ProbeID)
		p.ServerAlerts = h.store.GetCounter("alerts:probe:" + p.ProbeID)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (h *Hub) GetProbeDetail(probeID string) (map[string]any, error) {
	probes, err := h.ListProbes()
	if err != nil {
		return nil, err
	}
	var found *model.ProbeNode
	for i := range probes {
		if probes[i].ProbeID == probeID {
			found = &probes[i]
			break
		}
	}
	if found == nil {
		return nil, errors.New("探针节点不存在")
	}

	listeners := h.loadProbeListeners(probeID)

	since := time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02 15:00")
	tRows, _ := h.store.ReadDB.Query(`
SELECT hour_bucket, events_count, alerts_count
FROM hourly_metrics WHERE probe_id = ? AND hour_bucket >= ? ORDER BY hour_bucket ASC`, probeID, since)
	trends := make([]map[string]any, 0)
	if tRows != nil {
		defer tRows.Close()
		for tRows.Next() {
			var b string
			var ec, ac int64
			if tRows.Scan(&b, &ec, &ac) == nil {
				trends = append(trends, map[string]any{"time": b, "events": ec, "alerts": ac})
			}
		}
	}

	return map[string]any{
		"probe":     found,
		"listeners": listeners,
		"trends":    trends,
	}, nil
}

func (h *Hub) UpdateProbeMeta(probeID, name, region string) error {
	h.store.WriteMu.Lock()
	_, err := h.store.WriteDB.Exec(`UPDATE probes SET probe_name = ?, region = ?, updated_at = ? WHERE probe_id = ?`,
		strings.TrimSpace(name), strings.TrimSpace(region), time.Now().UTC(), probeID)
	if err == nil && strings.TrimSpace(name) != "" {
		_, _ = h.store.WriteDB.Exec(`UPDATE listeners SET probe_name = ? WHERE probe_id = ?`, strings.TrimSpace(name), probeID)
	}
	h.store.WriteMu.Unlock()
	return err
}

func (h *Hub) DeleteProbe(probeID string) error {
	h.store.WriteMu.Lock()
	_, _ = h.store.WriteDB.Exec(`DELETE FROM probe_commands WHERE probe_id = ?`, probeID)
	_, _ = h.store.WriteDB.Exec(`DELETE FROM listeners WHERE probe_id = ?`, probeID)
	_, err := h.store.WriteDB.Exec(`DELETE FROM probes WHERE probe_id = ?`, probeID)
	h.store.WriteMu.Unlock()
	return err
}

func (h *Hub) loadProbeListeners(probeID string) []model.Listener {
	rows, err := h.store.ReadDB.Query(`
SELECT id, probe_id, probe_name, name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy,
       status, last_error, started_at, total_connections, total_events, created_at, updated_at
FROM listeners WHERE probe_id = ? ORDER BY port ASC`, probeID)
	if err != nil {
		return []model.Listener{}
	}
	defer rows.Close()
	out := make([]model.Listener, 0)
	for rows.Next() {
		var l model.Listener
		var en, auto int
		var started sql.NullTime
		if rows.Scan(
			&l.ID, &l.ProbeID, &l.ProbeName, &l.Name, &l.BindIP, &l.Port, &l.Protocol, &l.ServiceName, &en, &auto,
			&l.Banner, &l.SimulationPolicy, &l.Status, &l.LastError, &started,
			&l.TotalConnections, &l.TotalEvents, &l.CreatedAt, &l.UpdatedAt,
		) == nil {
			l.Enabled = en == 1
			l.AutoStart = auto == 1
			if started.Valid {
				t := started.Time
				l.StartedAt = &t
			}
			out = append(out, l)
		}
	}
	return out
}
