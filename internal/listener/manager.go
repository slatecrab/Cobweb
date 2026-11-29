package listener

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/model"
	"nettrap/internal/protocol"
	"nettrap/internal/storage"
)

var SupportedProtocols = map[string]struct{}{
	"ftp": {}, "ssh": {}, "http": {}, "https": {},
	"smb": {}, "mssql": {}, "mysql": {}, "postgresql": {}, "oracle": {},
	"rdp": {}, "redis": {}, "nacos": {},
}

type runner struct {
	id          int64
	meta        model.Listener
	ln          net.Listener
	cancel      context.CancelFunc
	done        chan struct{}
	sem         chan struct{}
	ipMu        sync.Mutex
	ipConns     map[string]int
	activeConns atomic.Int64
	tlsCfg      *tls.Config
}

type Manager struct {
	store     *storage.Store
	cfg       *config.Config
	emit      protocol.EventSink
	probeID   string
	probeName string
	probeIP   string
	localMode bool // true on Probe (actually binds TCP sockets); false on Server (manages remote probe listener table)

	mu      sync.RWMutex
	runners map[int64]*runner

	pageMu     sync.RWMutex
	globalHTML []byte
	portHTML   map[int][]byte
	pageNames  map[string]string
}

func NewManager(store *storage.Store, cfg *config.Config, sink protocol.EventSink) *Manager {
	if sink == nil {
		sink = func(*model.Event) {}
	}
	m := &Manager{
		store:     store,
		cfg:       cfg,
		emit:      sink,
		probeID:   "local",
		probeName: "本地探针",
		localMode: true,
		runners:   make(map[int64]*runner),
		portHTML:  make(map[int][]byte),
		pageNames: make(map[string]string),
	}
	m.reloadWebPagesMemoryCache()
	return m
}

func (m *Manager) SetServerRemoteOnlyMode() {
	m.localMode = false
}

func (m *Manager) SetProbeIdentity(probeID, probeName, probeIP string) {
	if probeID != "" {
		m.probeID = probeID
	}
	if probeName != "" {
		m.probeName = probeName
	}
	m.probeIP = probeIP
	m.store.WriteMu.Lock()
	_, _ = m.store.WriteDB.Exec(`UPDATE listeners SET probe_id = ?, probe_name = ? WHERE probe_id = 'local' OR probe_id = ''`, m.probeID, m.probeName)
	m.store.WriteMu.Unlock()
}

func (m *Manager) SetEventSink(sink protocol.EventSink) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.emit = sink
}

func (m *Manager) StartAutoListeners() {
	if !m.localMode {
		return
	}
	list, err := m.ListByProbe("")
	if err != nil {
		slog.Error("failed to list listeners for autostart", "error", err)
		return
	}
	for _, item := range list {
		if item.Enabled && item.AutoStart {
			if err := m.Start(item.ID); err != nil {
				slog.Warn("listener autostart warning", "id", item.ID, "port", item.Port, "protocol", item.Protocol, "error", err)
			}
		}
	}
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	ids := make([]int64, 0, len(m.runners))
	for id := range m.runners {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.Stop(id)
	}
}

func (m *Manager) SummaryStats() (total int, running int, activeConns int64) {
	list, err := m.ListByProbe("")
	if err == nil {
		total = len(list)
		if !m.localMode {
			for _, l := range list {
				if l.Status == model.ListenerRunning {
					running++
				}
			}
			return total, running, 0
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	running = len(m.runners)
	for _, r := range m.runners {
		activeConns += r.activeConns.Load()
	}
	return total, running, activeConns
}

func (m *Manager) List() ([]model.Listener, error) {
	return m.ListByProbe("")
}

func (m *Manager) ListByProbe(probeID string) ([]model.Listener, error) {
	where := "1=1"
	var args []any
	if strings.TrimSpace(probeID) != "" {
		where = "probe_id = ?"
		args = append(args, strings.TrimSpace(probeID))
	}
	rows, err := m.store.ReadDB.Query(`
SELECT id, probe_id, probe_name, name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy,
       status, last_error, started_at, total_connections, total_events, created_at, updated_at
FROM listeners WHERE `+where+` ORDER BY probe_id ASC, port ASC, id ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]model.Listener, 0)
	for rows.Next() {
		var l model.Listener
		var en, auto int
		var started sql.NullTime
		if err := rows.Scan(
			&l.ID, &l.ProbeID, &l.ProbeName, &l.Name, &l.BindIP, &l.Port, &l.Protocol, &l.ServiceName, &en, &auto,
			&l.Banner, &l.SimulationPolicy, &l.Status, &l.LastError, &started,
			&l.TotalConnections, &l.TotalEvents, &l.CreatedAt, &l.UpdatedAt,
		); err != nil {
			return nil, err
		}
		l.Enabled = en == 1
		l.AutoStart = auto == 1
		if started.Valid {
			t := started.Time
			l.StartedAt = &t
		}
		if m.localMode {
			if r, ok := m.runners[l.ID]; ok {
				l.Status = model.ListenerRunning
				l.ActiveConnections = r.activeConns.Load()
			} else if l.Status == model.ListenerRunning {
				l.Status = model.ListenerStopped
			}
		}
		if l.Protocol == "http" || l.Protocol == "https" {
			l.CustomPageName = m.customPageNameFor(l.ProbeID, l.Port)
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (m *Manager) Get(id int64) (*model.Listener, error) {
	var l model.Listener
	var en, auto int
	var started sql.NullTime
	err := m.store.ReadDB.QueryRow(`
SELECT id, probe_id, probe_name, name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy,
       status, last_error, started_at, total_connections, total_events, created_at, updated_at
FROM listeners WHERE id = ?`, id).Scan(
		&l.ID, &l.ProbeID, &l.ProbeName, &l.Name, &l.BindIP, &l.Port, &l.Protocol, &l.ServiceName, &en, &auto,
		&l.Banner, &l.SimulationPolicy, &l.Status, &l.LastError, &started,
		&l.TotalConnections, &l.TotalEvents, &l.CreatedAt, &l.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	l.Enabled = en == 1
	l.AutoStart = auto == 1
	if started.Valid {
		t := started.Time
		l.StartedAt = &t
	}
	if m.localMode {
		m.mu.RLock()
		if r, ok := m.runners[l.ID]; ok {
			l.Status = model.ListenerRunning
			l.ActiveConnections = r.activeConns.Load()
		}
		m.mu.RUnlock()
	}
	if l.Protocol == "http" || l.Protocol == "https" {
		l.CustomPageName = m.customPageNameFor(l.ProbeID, l.Port)
	}
	return &l, nil
}

func validateListenerInput(l *model.Listener, reservedPorts ...int) error {
	l.Name = strings.TrimSpace(l.Name)
	if l.Name == "" {
		return errors.New("监听器名称不能为空")
	}
	l.BindIP = strings.TrimSpace(l.BindIP)
	if l.BindIP == "" {
		l.BindIP = "0.0.0.0"
	}
	if net.ParseIP(l.BindIP) == nil {
		return fmt.Errorf("无效的绑定 IP 地址: %s", l.BindIP)
	}
	if l.Port < 1 || l.Port > 65535 {
		return fmt.Errorf("监听端口必须在 1~65535 之间: %d", l.Port)
	}
	for _, rp := range reservedPorts {
		if rp > 0 && l.Port == rp {
			return fmt.Errorf("蜜罐监听端口不能与系统管理/通信端口 (%d) 相同", rp)
		}
	}
	l.Protocol = strings.ToLower(strings.TrimSpace(l.Protocol))
	if l.Protocol == "postgres" {
		l.Protocol = "postgresql"
	}
	if _, ok := SupportedProtocols[l.Protocol]; !ok {
		return fmt.Errorf("不支持的模拟协议类型: %s", l.Protocol)
	}
	l.ServiceName = strings.TrimSpace(l.ServiceName)
	if l.ServiceName == "" {
		l.ServiceName = strings.ToUpper(l.Protocol)
	}
	if strings.TrimSpace(l.SimulationPolicy) == "" {
		l.SimulationPolicy = "{}"
	} else {
		var js map[string]any
		if err := json.Unmarshal([]byte(l.SimulationPolicy), &js); err != nil {
			return errors.New("模拟策略必须为合法 JSON 对象")
		}
	}
	return nil
}

func (m *Manager) Create(input model.Listener) (*model.Listener, error) {
	if err := validateListenerInput(&input, m.cfg.Server.Port, m.cfg.ProbeHub.Port); err != nil {
		return nil, err
	}
	if input.ProbeID == "" {
		input.ProbeID = m.probeID
	}
	if input.ProbeName == "" {
		input.ProbeName = m.probeName
	}
	now := time.Now().UTC()
	en := 0
	if input.Enabled {
		en = 1
	}
	auto := 0
	if input.AutoStart {
		auto = 1
	}

	m.store.WriteMu.Lock()
	res, err := m.store.WriteDB.Exec(`
INSERT INTO listeners(probe_id, probe_name, name, bind_ip, port, protocol, service_name, enabled, auto_start, banner, simulation_policy, status, last_error, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Stopped', '', ?, ?)`,
		input.ProbeID, input.ProbeName, input.Name, input.BindIP, input.Port, input.Protocol, input.ServiceName, en, auto, input.Banner, input.SimulationPolicy, now, now)
	m.store.WriteMu.Unlock()
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("探针 [%s] 上已存在监听地址 %s:%d", input.ProbeID, input.BindIP, input.Port)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	if m.localMode && input.Enabled && input.AutoStart {
		_ = m.Start(id)
	}
	return m.Get(id)
}

func (m *Manager) Update(id int64, input model.Listener) (*model.Listener, error) {
	cur, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if err := validateListenerInput(&input, m.cfg.Server.Port, m.cfg.ProbeHub.Port); err != nil {
		return nil, err
	}
	if input.ProbeID == "" {
		input.ProbeID = cur.ProbeID
	}
	if input.ProbeName == "" {
		input.ProbeName = cur.ProbeName
	}

	wasRunning := m.isRunning(id)
	if m.localMode && wasRunning {
		_ = m.Stop(id)
	}

	en := 0
	if input.Enabled {
		en = 1
	}
	auto := 0
	if input.AutoStart {
		auto = 1
	}
	now := time.Now().UTC()

	m.store.WriteMu.Lock()
	_, err = m.store.WriteDB.Exec(`
UPDATE listeners SET probe_id=?, probe_name=?, name=?, bind_ip=?, port=?, protocol=?, service_name=?, enabled=?, auto_start=?, banner=?, simulation_policy=?, updated_at=?
WHERE id=?`,
		input.ProbeID, input.ProbeName, input.Name, input.BindIP, input.Port, input.Protocol, input.ServiceName, en, auto, input.Banner, input.SimulationPolicy, now, id)
	if err == nil && (cur.Port != input.Port || cur.ProbeID != input.ProbeID) {
		_, _ = m.store.WriteDB.Exec(`UPDATE web_honeypot_pages SET scope = ?, updated_at = ? WHERE scope = ?`,
			ListenerWebScope(input.ProbeID, input.Port), now, ListenerWebScope(cur.ProbeID, cur.Port))
	}
	m.store.WriteMu.Unlock()
	if err != nil {
		return nil, err
	}
	if cur.Port != input.Port || cur.ProbeID != input.ProbeID {
		m.reloadWebPagesMemoryCache()
	}

	if m.localMode && input.Enabled && (wasRunning || input.AutoStart) {
		_ = m.Start(id)
	}
	return m.Get(id)
}

func (m *Manager) Delete(id int64) error {
	cur, _ := m.Get(id)
	if m.localMode {
		_ = m.Stop(id)
	}
	m.store.WriteMu.Lock()
	_, err := m.store.WriteDB.Exec(`DELETE FROM listeners WHERE id = ?`, id)
	if cur != nil {
		_, _ = m.store.WriteDB.Exec(`DELETE FROM web_honeypot_pages WHERE scope = ? OR scope = ?`,
			ListenerWebScope(cur.ProbeID, cur.Port), fmt.Sprintf("port:%d", cur.Port))
	}
	m.store.WriteMu.Unlock()
	if cur != nil {
		m.reloadWebPagesMemoryCache()
	}
	return err
}

// UpsertByPort is used on Probe when applying remote upsert/delete/start/stop commands sent from Server.
func (m *Manager) ApplyRemoteCommand(cmdType string, payload map[string]any) error {
	port := int(asFloat(payload["port"]))
	bindIP := asString(payload["bind_ip"])
	if bindIP == "" {
		bindIP = "0.0.0.0"
	}

	findByPort := func() (*model.Listener, error) {
		list, err := m.ListByProbe(m.probeID)
		if err != nil {
			return nil, err
		}
		for _, l := range list {
			if l.Port == port && (l.BindIP == bindIP || bindIP == "") {
				cp := l
				return &cp, nil
			}
		}
		for _, l := range list {
			if l.Port == port {
				cp := l
				return &cp, nil
			}
		}
		return nil, errors.New("not found")
	}

	switch cmdType {
	case "listener_start":
		if l, err := findByPort(); err == nil {
			return m.Start(l.ID)
		}
	case "listener_stop":
		if l, err := findByPort(); err == nil {
			return m.Stop(l.ID)
		}
	case "listener_restart":
		if l, err := findByPort(); err == nil {
			return m.Restart(l.ID)
		}
	case "listener_delete":
		if l, err := findByPort(); err == nil {
			return m.Delete(l.ID)
		}
	case "listener_upsert":
		oldPort := int(asFloat(payload["old_port"]))
		spec := model.Listener{
			ProbeID:          m.probeID,
			ProbeName:        m.probeName,
			Name:             asString(payload["name"]),
			BindIP:           bindIP,
			Port:             port,
			Protocol:         asString(payload["protocol"]),
			ServiceName:      asString(payload["service_name"]),
			Banner:           asString(payload["banner"]),
			SimulationPolicy: asString(payload["simulation_policy"]),
			Enabled:          asBool(payload["enabled"], true),
			AutoStart:        asBool(payload["auto_start"], true),
		}
		if oldPort > 0 {
			list, _ := m.ListByProbe(m.probeID)
			for _, l := range list {
				if l.Port == oldPort {
					_, err := m.Update(l.ID, spec)
					return err
				}
			}
		}
		if existing, err := findByPort(); err == nil {
			_, err = m.Update(existing.ID, spec)
			return err
		}
		_, err := m.Create(spec)
		return err
	}
	return nil
}

func (m *Manager) isRunning(id int64) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.runners[id]
	return ok
}

func (m *Manager) Start(id int64) error {
	l, err := m.Get(id)
	if err != nil {
		return err
	}
	if !l.Enabled {
		m.store.WriteMu.Lock()
		_, _ = m.store.WriteDB.Exec(`UPDATE listeners SET enabled = 1, updated_at = ? WHERE id = ?`, time.Now().UTC(), id)
		m.store.WriteMu.Unlock()
		l.Enabled = true
	}
	if !m.localMode {
		return nil
	}

	m.mu.Lock()
	if _, already := m.runners[id]; already {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	if l.Port == m.cfg.ProbeHub.Port {
		m.updateState(id, model.ListenerConfigError, "蜜罐端口不能占用探针心跳端口 50006", nil)
		return errors.New("蜜罐端口不能占用探针心跳端口")
	}

	var tlsCfg *tls.Config
	if l.Protocol == "https" {
		certFile, keyFile, certErr := m.resolveCertPaths(l)
		if certErr != nil {
			m.updateState(id, model.ListenerConfigError, certErr.Error(), nil)
			return certErr
		}
		pair, loadErr := tls.LoadX509KeyPair(certFile, keyFile)
		if loadErr != nil {
			m.updateState(id, model.ListenerConfigError, "加载 TLS 证书失败: "+loadErr.Error(), nil)
			return loadErr
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{pair},
			MinVersion:   tls.VersionTLS10,
		}
	}

	addr := fmt.Sprintf("%s:%d", l.BindIP, l.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		status := classifyListenError(err)
		m.updateState(id, status, err.Error(), nil)
		return fmt.Errorf("%s: %w", status, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	maxConn := m.cfg.Honeypot.MaxConnectionsPerListener
	if maxConn <= 0 {
		maxConn = 256
	}
	r := &runner{
		id:      id,
		meta:    *l,
		ln:      ln,
		cancel:  cancel,
		done:    make(chan struct{}),
		sem:     make(chan struct{}, maxConn),
		ipConns: make(map[string]int),
		tlsCfg:  tlsCfg,
	}

	m.mu.Lock()
	m.runners[id] = r
	m.mu.Unlock()

	now := time.Now().UTC()
	m.updateState(id, model.ListenerRunning, "", &now)

	go m.acceptLoop(ctx, r)
	return nil
}

func (m *Manager) Stop(id int64) error {
	if !m.localMode {
		return nil
	}
	m.mu.Lock()
	r, ok := m.runners[id]
	if ok {
		delete(m.runners, id)
	}
	m.mu.Unlock()

	if ok {
		r.cancel()
		_ = r.ln.Close()
		select {
		case <-r.done:
		case <-time.After(3 * time.Second):
		}
	}
	m.updateState(id, model.ListenerStopped, "", nil)
	return nil
}

func (m *Manager) Restart(id int64) error {
	_ = m.Stop(id)
	return m.Start(id)
}

func (m *Manager) acceptLoop(ctx context.Context, r *runner) {
	defer close(r.done)
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("honeypot listener acceptLoop panic isolated", "listener_id", r.id, "panic", rec)
			m.mu.Lock()
			delete(m.runners, r.id)
			m.mu.Unlock()
			m.updateState(r.id, model.ListenerFailed, fmt.Sprintf("panic recovered: %v", rec), nil)
		}
	}()

	for {
		conn, err := r.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Warn("listener accept error", "listener_id", r.id, "port", r.meta.Port, "error", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}

		select {
		case r.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		srcHost, srcPort := splitAddr(conn.RemoteAddr())
		if !r.acquireIPSlot(srcHost, m.cfg.Honeypot.MaxConnectionsPerIP) {
			<-r.sem
			_ = conn.Close()
			continue
		}

		r.activeConns.Add(1)
		m.incrementCounter(r.id, 1, 0)

		go m.handleConn(r, conn, srcHost, srcPort)
	}
}

func (m *Manager) handleConn(r *runner, conn net.Conn, srcIP string, srcPort int) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("honeypot connection panic isolated", "listener_id", r.id, "src_ip", srcIP, "panic", rec)
		}
		_ = conn.Close()
		r.releaseIPSlot(srcIP)
		r.activeConns.Add(-1)
		<-r.sem
	}()

	dstHost, dstPort := splitAddr(conn.LocalAddr())
	if dstPort == 0 {
		dstPort = r.meta.Port
	}

	m.mu.RLock()
	sink := m.emit
	m.mu.RUnlock()

	var customHTML []byte
	if r.meta.Protocol == "http" || r.meta.Protocol == "https" {
		customHTML = m.ResolveHTMLForPort(r.meta.Port)
	}

	cc := &protocol.ConnContext{
		Conn:       conn,
		Listener:   r.meta,
		Honeypot:   m.cfg.Honeypot,
		TLSConfig:  r.tlsCfg,
		CustomHTML: customHTML,
		StartedAt:  time.Now().UTC(),
		SessionID:  uuid.NewString(),
		SourceIP:   srcIP,
		SourcePort: srcPort,
		DestIP:     dstHost,
		DestPort:   dstPort,
		Emit: func(ev *model.Event) {
			ev.ProbeID = m.probeID
			ev.ProbeName = m.probeName
			ev.ProbeIP = m.probeIP
			ev.DurationMs = time.Since(ev.Timestamp).Milliseconds()
			m.incrementCounter(r.id, 0, 1)
			sink(ev)
		},
	}
	protocol.Dispatch(cc)
}

func (r *runner) acquireIPSlot(ip string, limit int) bool {
	if limit <= 0 {
		limit = 16
	}
	r.ipMu.Lock()
	defer r.ipMu.Unlock()
	if r.ipConns[ip] >= limit {
		return false
	}
	r.ipConns[ip]++
	return true
}

func (r *runner) releaseIPSlot(ip string) {
	r.ipMu.Lock()
	defer r.ipMu.Unlock()
	if r.ipConns[ip] <= 1 {
		delete(r.ipConns, ip)
	} else {
		r.ipConns[ip]--
	}
}

func (m *Manager) updateState(id int64, status, lastErr string, startedAt *time.Time) {
	m.store.WriteMu.Lock()
	defer m.store.WriteMu.Unlock()
	if startedAt != nil {
		_, _ = m.store.WriteDB.Exec(`UPDATE listeners SET status=?, last_error=?, started_at=?, updated_at=? WHERE id=?`,
			status, lastErr, *startedAt, time.Now().UTC(), id)
	} else {
		_, _ = m.store.WriteDB.Exec(`UPDATE listeners SET status=?, last_error=?, updated_at=? WHERE id=?`,
			status, lastErr, time.Now().UTC(), id)
	}
}

func (m *Manager) incrementCounter(id int64, connDelta, eventDelta int64) {
	m.store.WriteMu.Lock()
	defer m.store.WriteMu.Unlock()
	_, _ = m.store.WriteDB.Exec(`UPDATE listeners SET total_connections = total_connections + ?, total_events = total_events + ? WHERE id = ?`,
		connDelta, eventDelta, id)
}

func (m *Manager) resolveCertPaths(l *model.Listener) (string, string, error) {
	var pol struct {
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
	}
	_ = json.Unmarshal([]byte(l.SimulationPolicy), &pol)
	if pol.CertFile != "" && pol.KeyFile != "" {
		return pol.CertFile, pol.KeyFile, nil
	}
	return crypto.EnsureSelfSignedCert(m.cfg.Honeypot.CertDir, "gateway.internal.local")
}

func (m *Manager) InspectDefaultCert() (*crypto.CertMeta, error) {
	certFile, keyFile, err := crypto.EnsureSelfSignedCert(m.cfg.Honeypot.CertDir, "gateway.internal.local")
	if err != nil {
		return nil, err
	}
	return crypto.InspectCert(certFile, keyFile)
}

func (m *Manager) UpdateDefaultCert(certPEM, keyPEM string) (*crypto.CertMeta, error) {
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return nil, fmt.Errorf("无效的证书或私钥对: %w", err)
	}
	if err := os.MkdirAll(m.cfg.Honeypot.CertDir, 0700); err != nil {
		return nil, err
	}
	certPath := filepath.Join(m.cfg.Honeypot.CertDir, "honeypot.crt")
	keyPath := filepath.Join(m.cfg.Honeypot.CertDir, "honeypot.key")
	if err := os.WriteFile(certPath, []byte(certPEM), 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0600); err != nil {
		return nil, err
	}
	return crypto.InspectCert(certPath, keyPath)
}

func classifyListenError(err error) string {
	msg := strings.ToLower(err.Error())
	if errors.Is(err, syscall.EADDRINUSE) || strings.Contains(msg, "address already in use") || strings.Contains(msg, "only one usage of each socket address") || strings.Contains(msg, "forbidden by its access permissions") {
		return model.ListenerPortConflict
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, os.ErrPermission) || strings.Contains(msg, "permission denied") || strings.Contains(msg, "access is denied") {
		return model.ListenerPermissionDenied
	}
	return model.ListenerFailed
}

func splitAddr(addr net.Addr) (string, int) {
	if addr == nil {
		return "", 0
	}
	if ta, ok := addr.(*net.TCPAddr); ok {
		return ta.IP.String(), ta.Port
	}
	h, p, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String(), 0
	}
	var port int
	_, _ = fmt.Sscanf(p, "%d", &port)
	return h, port
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func asFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	}
	return 0
}

func asBool(v any, def bool) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return def
}
