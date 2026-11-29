package probe

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/listener"
	"nettrap/internal/storage"
	"nettrap/internal/version"
	"nettrap/internal/whitelist"
)

// Agent runs inside standalone nettrap-probe processes: sends heartbeats to Server:50006,
// executes remote listener/rule commands, and reliably replicates local SQLite events & alerts to Server.
type Agent struct {
	cfg       *config.Config
	store     *storage.Store
	lnMgr     *listener.Manager
	evSvc     *event.Service
	alertMgr  *alert.Manager
	detEng    *detector.Engine
	wlMgr     *whitelist.Manager
	client    *http.Client
	startedAt time.Time

	probeID       string
	probeName     string
	hostname      string
	reportIP      string
	rulesHash     string
	whitelistHash string
	webPageHash   string
	initDone      chan struct{}
	initOnce      sync.Once

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func ResolveIdentity(cfg *config.Config) (probeID, probeName, hostname, reportIP string) {
	hostname, _ = os.Hostname()
	if hostname == "" {
		hostname = "probe-host"
	}

	probeID = strings.TrimSpace(cfg.Probe.ProbeID)
	if probeID == "" && cfg.Probe.ProbeIDFile != "" {
		if b, err := os.ReadFile(cfg.Probe.ProbeIDFile); err == nil && strings.TrimSpace(string(b)) != "" {
			probeID = strings.TrimSpace(string(b))
		}
	}
	if probeID == "" {
		probeID = "probe-" + uuid.NewString()[:8]
		if cfg.Probe.ProbeIDFile != "" {
			_ = os.MkdirAll(filepath.Dir(cfg.Probe.ProbeIDFile), 0700)
			_ = os.WriteFile(cfg.Probe.ProbeIDFile, []byte(probeID), 0600)
		}
	}

	probeName = strings.TrimSpace(cfg.Probe.ProbeName)
	if probeName == "" {
		probeName = hostname + " (" + probeID + ")"
	}

	reportIP = strings.TrimSpace(cfg.Probe.ReportIP)
	if reportIP == "" {
		reportIP = detectPrimaryIP()
	}
	return probeID, probeName, hostname, reportIP
}

func NewAgent(cfg *config.Config, store *storage.Store, lnMgr *listener.Manager, evSvc *event.Service, alertMgr *alert.Manager, detEng *detector.Engine) *Agent {
	pid, pname, host, rip := ResolveIdentity(cfg)
	lnMgr.SetProbeIdentity(pid, pname, rip)
	evSvc.SetProbeIdentity(pid, pname, rip)
	alertMgr.SetProbeIdentity(pid, pname, rip)

	ctx, cancel := context.WithCancel(context.Background())
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	expectedPin := strings.ToLower(strings.TrimSpace(cfg.Probe.TLSFingerprint))
	if expectedPin != "" && !strings.HasPrefix(expectedPin, "sha256:") {
		expectedPin = "sha256:" + expectedPin
	}
	useTLS := cfg.Probe.TLSEnabled || expectedPin != "" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.Probe.ServerAddr)), "https://")
	if useTLS {
		transport.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // Leaf verified via strict SHA-256 certificate pinning below
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("server presented no TLS certificate")
				}
				gotPin := strings.ToLower(crypto.CertFingerprintBytes(rawCerts[0]))
				if expectedPin != "" {
					if subtle.ConstantTimeCompare([]byte(gotPin), []byte(expectedPin)) != 1 {
						return fmt.Errorf("TLS 证书指纹防劫持校验失败 (疑似中间人攻击): 期望 %s, 实际 %s", expectedPin, gotPin)
					}
					return nil
				}
				if cfg.Probe.TLSSkipVerify {
					return nil
				}
				return fmt.Errorf("未配置服务端证书指纹 tls_fingerprint (对端指纹: %s)，请传入 -tls-pin 或重新下载探针包", gotPin)
			},
		}
	}

	a := &Agent{
		cfg:       cfg,
		store:     store,
		lnMgr:     lnMgr,
		evSvc:     evSvc,
		alertMgr:  alertMgr,
		detEng:    detEng,
		probeID:   pid,
		probeName: pname,
		hostname:  host,
		reportIP:  rip,
		initDone:  make(chan struct{}),
		startedAt: time.Now().UTC(),
		client: &http.Client{
			Timeout:   12 * time.Second,
			Transport: transport,
		},
		cancel: cancel,
	}

	a.wg.Add(2)
	go a.heartbeatLoop(ctx)
	go a.syncTelemetryLoop(ctx)
	return a
}

func (a *Agent) ProbeID() string   { return a.probeID }
func (a *Agent) ProbeName() string { return a.probeName }

func (a *Agent) SetWhitelistManager(wl *whitelist.Manager) {
	a.wlMgr = wl
}

// WaitInitialAttempt waits briefly for the first registration attempt so CLI startup logs show connection status before backgrounding.
func (a *Agent) WaitInitialAttempt(maxWait time.Duration) {
	select {
	case <-a.initDone:
	case <-time.After(maxWait):
	}
}

func (a *Agent) Close() {
	a.cancel()
	a.wg.Wait()
}

func (a *Agent) serverURL(path string) string {
	addr := strings.TrimSpace(a.cfg.Probe.ServerAddr)
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		if a.cfg.Probe.TLSEnabled || strings.TrimSpace(a.cfg.Probe.TLSFingerprint) != "" {
			addr = "https://" + addr
		} else {
			addr = "http://" + addr
		}
	}
	return strings.TrimRight(addr, "/") + path
}

func (a *Agent) postJSON(ctx context.Context, path string, reqBody any, respBody any, compress bool) error {
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	var bodyReader *bytes.Reader
	gzipped := false
	if compress && len(raw) > 2048 {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(raw); err == nil && gz.Close() == nil {
			bodyReader = bytes.NewReader(buf.Bytes())
			gzipped = true
		}
	}
	if bodyReader == nil {
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.serverURL(path), bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if gzipped {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if a.cfg.Probe.SharedToken != "" {
		req.Header.Set(TokenHeader, a.cfg.Probe.SharedToken)
	}

	resp, err := a.client.Do(req)
	if err != nil {
		// Evict any half-open/stale NAT pooled TCP connections immediately so next retry dials fresh
		a.client.CloseIdleConnections()
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}
	if respBody != nil {
		return json.NewDecoder(resp.Body).Decode(respBody)
	}
	return nil
}

func (a *Agent) registerOnce(ctx context.Context) bool {
	v := version.Get()
	listeners, _ := a.lnMgr.ListByProbe(a.probeID)
	req := RegisterRequest{
		ProbeID:   a.probeID,
		ProbeName: a.probeName,
		Hostname:  a.hostname,
		IPAddress: a.reportIP,
		Region:    a.cfg.Probe.Region,
		OS:        v.OS,
		Arch:      v.Arch,
		Version:   v.Version,
		Listeners: listeners,
	}
	var resp RegisterResponse
	if err := a.postJSON(ctx, "/probe/v1/register", req, &resp, false); err != nil {
		slog.Warn("probe register to server failed (will retry, local honeypot & DB remain active)",
			"server", a.cfg.Probe.ServerAddr, "error", err)
		return false
	}
	slog.Info("probe registered with server", "probe_id", a.probeID, "server", a.cfg.Probe.ServerAddr)
	if len(resp.Rules) > 0 && a.detEng != nil {
		if err := a.detEng.ReplaceAllRulesFromServer(resp.Rules); err == nil {
			a.rulesHash = resp.RulesHash
		}
	}
	if resp.Whitelist != nil && a.wlMgr != nil {
		if err := a.wlMgr.ReplaceAllFromServer(resp.Whitelist); err == nil {
			a.whitelistHash = resp.WhitelistHash
		}
	}
	if resp.WebPageHash != "" && a.lnMgr != nil {
		if err := a.lnMgr.ReplaceSyncedWebPagesFromServer(resp.WebPages); err == nil {
			a.webPageHash = resp.WebPageHash
		} else {
			slog.Warn("probe skipped invalid web page sync on register", "error", err)
		}
	}
	return true
}

func (a *Agent) SendHeartbeatOnce(ctx context.Context) error {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	v := version.Get()
	listeners, _ := a.lnMgr.ListByProbe(a.probeID)

	hbReq := HeartbeatRequest{
		ProbeID:       a.probeID,
		ProbeName:     a.probeName,
		Hostname:      a.hostname,
		IPAddress:     a.reportIP,
		Region:        a.cfg.Probe.Region,
		OS:            v.OS,
		Arch:          v.Arch,
		Version:       v.Version,
		UptimeSeconds: int64(time.Since(a.startedAt).Seconds()),
		Goroutines:    runtime.NumGoroutine(),
		MemoryAllocMB: float64(mem.Alloc) / (1024 * 1024),
		DBSizeBytes:   a.store.FileSizeBytes(),
		LocalEvents:   a.store.GetCounter("events:all"),
		LocalAlerts:   a.store.GetCounter("alerts:all"),
		RulesHash:     a.rulesHash,
		WhitelistHash: a.whitelistHash,
		WebPageHash:   a.webPageHash,
		Listeners:     listeners,
	}
	var resp HeartbeatResponse
	if err := a.postJSON(ctx, "/probe/v1/heartbeat", hbReq, &resp, false); err != nil {
		return err
	}
	if len(resp.Rules) > 0 && a.detEng != nil {
		if err := a.detEng.ReplaceAllRulesFromServer(resp.Rules); err == nil {
			a.rulesHash = resp.RulesHash
		}
	}
	if resp.Whitelist != nil && a.wlMgr != nil {
		if err := a.wlMgr.ReplaceAllFromServer(resp.Whitelist); err == nil {
			a.whitelistHash = resp.WhitelistHash
		}
	}
	if resp.WebPagesSync && a.lnMgr != nil {
		if err := a.lnMgr.ReplaceSyncedWebPagesFromServer(resp.WebPages); err == nil {
			a.webPageHash = resp.WebPageHash
			slog.Info("probe updated HTTP/HTTPS honeypot HTML page from server", "hash", resp.WebPageHash, "custom_pages", len(resp.WebPages))
		} else {
			slog.Warn("probe rejected unsafe HTTP/HTTPS HTML page from server", "error", err)
		}
	}
	for _, cmd := range resp.Commands {
		if err := a.lnMgr.ApplyRemoteCommand(cmd.CommandType, cmd.Payload); err != nil {
			slog.Warn("probe failed applying remote command", "type", cmd.CommandType, "error", err)
		} else {
			slog.Info("probe applied remote server command", "type", cmd.CommandType)
		}
	}
	return nil
}

func (a *Agent) SyncPendingOnce(ctx context.Context) (int, int, error) {
	evs, err := a.evSvc.ListUnsynced(a.cfg.Probe.SyncBatchSize)
	if err != nil {
		return 0, 0, err
	}
	als, err := a.alertMgr.ListUnsynced(100)
	if err != nil {
		return 0, 0, err
	}
	if len(evs) == 0 && len(als) == 0 {
		return 0, 0, nil
	}

	req := TelemetryBatchRequest{
		ProbeID:   a.probeID,
		ProbeName: a.probeName,
		ProbeIP:   a.reportIP,
		Events:    evs,
		Alerts:    als,
	}
	var resp TelemetryBatchResponse
	if err := a.postJSON(ctx, "/probe/v1/ingest", req, &resp, true); err != nil {
		return 0, 0, err
	}
	if len(resp.AckEventIDs) > 0 {
		_ = a.evSvc.MarkSynced(resp.AckEventIDs)
	}
	if len(resp.AckAlertUIDs) > 0 {
		_ = a.alertMgr.MarkSynced(resp.AckAlertUIDs)
	}
	return len(resp.AckEventIDs), len(resp.AckAlertUIDs), nil
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	defer a.wg.Done()
	registered := a.registerOnce(ctx)
	a.initOnce.Do(func() { close(a.initDone) })

	interval := time.Duration(a.cfg.Probe.HeartbeatSeconds) * time.Second
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						slog.Error("probe heartbeat panic recovered", "panic", rec)
					}
				}()
				if !registered {
					registered = a.registerOnce(ctx)
				}
				if err := a.SendHeartbeatOnce(ctx); err != nil {
					slog.Warn("probe heartbeat failed (will auto-reconnect)", "server", a.cfg.Probe.ServerAddr, "error", err)
				}
			}()
		}
	}
}

func (a *Agent) syncTelemetryLoop(ctx context.Context) {
	defer a.wg.Done()
	interval := time.Duration(a.cfg.Probe.SyncIntervalMs) * time.Millisecond
	if interval < 200*time.Millisecond {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			// Best-effort final flush before exit
			flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, _, _ = a.SyncPendingOnce(flushCtx)
			cancel()
			return
		case <-ticker.C:
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						slog.Error("probe telemetry sync panic recovered", "panic", rec)
					}
				}()
				for round := 0; round < 5; round++ {
					ne, na, err := a.SyncPendingOnce(ctx)
					if err != nil || (ne < a.cfg.Probe.SyncBatchSize && na == 0) {
						break
					}
				}
			}()
		}
	}
}

func detectPrimaryIP() string {
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				if ip4 := ipnet.IP.To4(); ip4 != nil {
					return ip4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}
