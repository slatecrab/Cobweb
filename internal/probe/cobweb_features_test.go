package probe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/listener"
	"nettrap/internal/model"
	"nettrap/internal/notify"
	"nettrap/internal/profile"
	"nettrap/internal/risk"
	"nettrap/internal/storage"
	"nettrap/internal/whitelist"
)

// Verifies:
// 1) Auto-generated random master token ("cwb_<48hex>") replacing hardcoded default.
// 2) 50006 TLS + SHA-256 Certificate Pinning (matching pin succeeds; tampered MITM pin is blocked).
// 3) Trusted IP/CIDR Whitelist ("ignore" vs "log_only") synced over 50006 and enforced without alerts or risk inflation.
// 4) Probe online -> offline transition automatically triggering HIGH alert + Webhook push with cooldown deduplication.
func TestCobwebTLSPinningWhitelistSyncAndOfflineAlertPush(t *testing.T) {
	dir := t.TempDir()

	// Mock Webhook receiver to capture Probe Offline alert push
	var webhookHits atomic.Int32
	var lastWebhookBody atomic.Value
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		lastWebhookBody.Store(string(b))
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer whSrv.Close()

	// --- 1. Server Setup (with default empty SharedToken -> auto-generates cwb_ random secret!) ---
	srvCfg := config.Default()
	srvCfg.Database.Path = filepath.Join(dir, "server.db")
	srvCfg.Honeypot.CertDir = filepath.Join(dir, "server-certs")
	srvCfg.Honeypot.SeedDefaultListeners = false
	srvCfg.ProbeHub.OfflineSeconds = 2
	srvCfg.Security.EncryptionKeyFile = filepath.Join(dir, "master.key")
	srvCfg.Security.WebhookAllowPrivateNetwork = true // allow local httptest webhook

	srvStore, err := storage.Open(srvCfg)
	if err != nil {
		t.Fatalf("open server store: %v", err)
	}
	defer srvStore.Close()

	if !strings.HasPrefix(srvCfg.ProbeHub.SharedToken, "cwb_") || len(srvCfg.ProbeHub.SharedToken) < 40 {
		t.Fatalf("expected auto-randomized high-entropy cwb_ master token, got %q", srvCfg.ProbeHub.SharedToken)
	}

	kb, _ := crypto.LoadOrCreateKeyBox(srvCfg.Security.EncryptionKeyFile)
	srvNotify := notify.NewService(srvStore, srvCfg, kb)
	defer srvNotify.Close()
	if _, err := srvNotify.CreateChannel(notify.ChannelInput{
		Name:            "运维群 Webhook",
		ChannelType:     "webhook",
		WebhookURL:      whSrv.URL + "/hook",
		Secret:          "cobweb-hmac-secret",
		Enabled:         true,
		CooldownSeconds: 60,
	}); err != nil {
		t.Fatalf("create notify channel: %v", err)
	}

	srvAlert := alert.NewManager(srvStore, nil)
	srvAlert.RegisterHook(srvNotify.EnqueueAlert)

	srvWl, err := whitelist.NewManager(srvStore)
	if err != nil {
		t.Fatalf("new server whitelist: %v", err)
	}
	// Configure 2 whitelist entries on Server:
	// - 10.99.0.0/16 -> ignore (Zabbix alive probe)
	// - 10.88.1.5 -> log_only (Internal vulnerability scanner)
	if _, err := srvWl.Create(model.WhitelistEntry{
		IPOrCIDR: "10.99.0.0/16", Name: "Zabbix 监控网段", Mode: model.WhitelistIgnore, Enabled: true,
	}); err != nil {
		t.Fatalf("create ignore whitelist: %v", err)
	}
	if _, err := srvWl.Create(model.WhitelistEntry{
		IPOrCIDR: "10.88.1.5", Name: "绿盟内网漏扫器", Mode: model.WhitelistLogOnly, Enabled: true,
	}); err != nil {
		t.Fatalf("create log_only whitelist: %v", err)
	}

	srvProf := profile.NewService(srvStore, nil)
	srvRisk := risk.NewEngine(srvStore, srvCfg, nil)
	srvDet, _ := detector.NewEngine(srvStore, srvAlert)
	srvEv := event.NewService(srvStore, nil)
	srvEv.SetWhitelistMatcher(srvWl.Match)
	srvEv.RegisterHook(srvProf.OnEvent)
	srvEv.RegisterHook(srvRisk.ScoreEvent)
	defer srvEv.Close()

	hub := NewHub(srvCfg, srvStore, srvEv, srvAlert, srvDet)
	hub.SetWhitelistManager(srvWl)
	defer func() { _ = hub.Shutdown(context.Background()) }()

	hubTLSServer := httptest.NewUnstartedServer(hub.httpSrv.Handler)
	hubTLSServer.TLS = hub.TLSConfig()
	hubTLSServer.StartTLS()
	defer hubTLSServer.Close()

	tlsAddr := strings.TrimPrefix(hubTLSServer.URL, "https://")
	issuedToken, _, err := hub.IssueProbeToken("核心区探针", "Core-VLAN", "windows-amd64")
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	// --- 2. Verify MITM / Wrong TLS Fingerprint is Strictly Blocked! ---
	badCfg := config.DefaultProbe()
	badCfg.Database.Path = filepath.Join(dir, "bad-probe.db")
	badCfg.Honeypot.SeedDefaultListeners = false
	badCfg.Probe.ServerAddr = tlsAddr
	badCfg.Probe.TLSEnabled = true
	badCfg.Probe.TLSFingerprint = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	badCfg.Probe.SharedToken = issuedToken
	badCfg.Probe.HeartbeatSeconds = 3600
	badCfg.Probe.SyncIntervalMs = 3600000

	badStore, _ := storage.Open(badCfg)
	defer badStore.Close()
	badEv := event.NewService(badStore, nil)
	defer badEv.Close()
	badAlert := alert.NewManager(badStore, nil)
	badDet, _ := detector.NewEngine(badStore, badAlert)
	badLn := listener.NewManager(badStore, badCfg, badEv.Ingest)
	defer badLn.StopAll()
	badAgent := NewAgent(badCfg, badStore, badLn, badEv, badAlert, badDet)
	defer badAgent.Close()

	if err := badAgent.SendHeartbeatOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "指纹") {
		t.Fatalf("expected MITM mismatched TLS fingerprint to be rejected, got err=%v", err)
	}

	// --- 3. Connect Good Probe with Authentic Server SHA-256 Pin & Verify Whitelist Sync! ---
	pCfg := config.DefaultProbe()
	pCfg.Database.Path = filepath.Join(dir, "good-probe.db")
	pCfg.Honeypot.SeedDefaultListeners = false
	pCfg.Probe.ProbeID = "probe-core-01"
	pCfg.Probe.ProbeName = "核心生产探针-01"
	pCfg.Probe.Region = "生产核心区"
	pCfg.Probe.ReportIP = "10.20.1.88"
	pCfg.Probe.ServerAddr = tlsAddr
	pCfg.Probe.TLSEnabled = true
	pCfg.Probe.TLSFingerprint = hub.TLSFingerprint()
	pCfg.Probe.SharedToken = issuedToken
	pCfg.Probe.HeartbeatSeconds = 3600
	pCfg.Probe.SyncIntervalMs = 3600000

	pStore, err := storage.Open(pCfg)
	if err != nil {
		t.Fatalf("open good probe store: %v", err)
	}
	defer pStore.Close()

	pWl, _ := whitelist.NewManager(pStore)
	pAlert := alert.NewManager(pStore, nil)
	pRisk := risk.NewEngine(pStore, pCfg, nil)
	pDet, _ := detector.NewEngine(pStore, pAlert)
	pEv := event.NewService(pStore, nil)
	pEv.SetWhitelistMatcher(pWl.Match)
	pEv.RegisterHook(pRisk.ScoreEvent)
	pEv.RegisterHook(pDet.ProcessEvent)
	defer pEv.Close()
	pLn := listener.NewManager(pStore, pCfg, pEv.Ingest)
	defer pLn.StopAll()

	pAgent := NewAgent(pCfg, pStore, pLn, pEv, pAlert, pDet)
	pAgent.SetWhitelistManager(pWl)
	defer pAgent.Close()

	ctx := context.Background()
	if err := pAgent.SendHeartbeatOnce(ctx); err != nil {
		t.Fatalf("good probe TLS pinned heartbeat failed: %v", err)
	}
	// Verify whitelist entries synced to Probe!
	syncedWL, _ := pWl.List()
	if len(syncedWL) != 2 {
		t.Fatalf("expected 2 whitelist entries synced to probe over TLS 50006, got %d", len(syncedWL))
	}

	// Simulate heavy multi-port scan from:
	// A) 10.99.5.12 (whitelisted "ignore" -> 0 events, 0 alerts)
	// B) 10.88.1.5  (whitelisted "log_only" -> 5 INFO events recorded, 0 alerts, 0 risk score!)
	for _, port := range []int{21, 22, 445, 3389, 6379} {
		pEv.Ingest(&model.Event{
			EventType: model.EventServiceProbe, EventLevel: model.LevelHigh,
			SourceIP: "10.99.5.12", SourcePort: 50000 + port, DestinationPort: port,
			Protocol: "TCP", ServiceName: "Probe", Timestamp: time.Now().UTC(), SessionID: "wl-ignore",
		})
		pEv.Ingest(&model.Event{
			EventType: model.EventServiceProbe, EventLevel: model.LevelHigh,
			SourceIP: "10.88.1.5", SourcePort: 51000 + port, DestinationPort: port,
			Protocol: "TCP", ServiceName: "Probe", Timestamp: time.Now().UTC(), SessionID: "wl-logonly",
		})
	}
	pEv.FlushNow()

	evsIgnore, cntIgnore, _ := pEv.Query(event.QueryFilter{SourceIP: "10.99.5.12", Page: 1, PageSize: 10})
	if cntIgnore != 0 || len(evsIgnore) != 0 {
		t.Fatalf("expected ignore-whitelisted IP 10.99.5.12 to drop all events, got %d", cntIgnore)
	}
	evsLogOnly, cntLogOnly, _ := pEv.Query(event.QueryFilter{SourceIP: "10.88.1.5", Page: 1, PageSize: 10})
	if cntLogOnly != 5 || evsLogOnly[0].EventLevel != model.LevelInfo || evsLogOnly[0].EventStatus != "whitelisted" {
		t.Fatalf("expected log_only scanner 10.88.1.5 to record 5 INFO whitelisted events, got cnt=%d first=%+v", cntLogOnly, evsLogOnly)
	}
	_, probeAlerts, _ := pAlert.List(alert.QueryFilter{Page: 1, PageSize: 10})
	if probeAlerts != 0 {
		t.Fatalf("expected 0 alerts generated for whitelisted scanner IPs, got %d", probeAlerts)
	}

	// --- 4. Simulate Probe Heartbeat Timeout -> Verify Automatic Offline Alert + Webhook Push & Cooldown! ---
	past := time.Now().UTC().Add(-10 * time.Second)
	srvStore.WriteMu.Lock()
	_, _ = srvStore.WriteDB.Exec(`UPDATE probes SET last_heartbeat_at = ? WHERE probe_id = 'probe-core-01'`, past)
	srvStore.WriteMu.Unlock()

	offlineCnt := hub.CheckOfflineProbesOnce()
	if offlineCnt != 1 {
		t.Fatalf("expected 1 timed-out probe transitioned to offline, got %d", offlineCnt)
	}

	// Wait briefly for async notification worker to deliver webhook
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && webhookHits.Load() == 0 {
		time.Sleep(30 * time.Millisecond)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected 1 webhook notification delivered for offline probe, got %d", webhookHits.Load())
	}
	bodyStr, _ := lastWebhookBody.Load().(string)
	if !strings.Contains(bodyStr, "探针节点失联离线告警") || !strings.Contains(bodyStr, "核心生产探针-01") {
		t.Fatalf("unexpected offline webhook payload: %s", bodyStr)
	}

	// Simulate probe briefly coming back online and timing out again within the 10-minute cooldown window -> should aggregate without spamming duplicate webhook!
	srvStore.WriteMu.Lock()
	_, _ = srvStore.WriteDB.Exec(`UPDATE probes SET status = 'online', last_heartbeat_at = ? WHERE probe_id = 'probe-core-01'`, past)
	srvStore.WriteMu.Unlock()
	_ = hub.CheckOfflineProbesOnce()
	time.Sleep(100 * time.Millisecond)
	if webhookHits.Load() != 1 {
		t.Fatalf("expected 10-minute cooldown deduplication to suppress duplicate offline webhook push, got %d hits", webhookHits.Load())
	}
}
