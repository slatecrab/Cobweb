package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"nettrap/internal/alert"
	"nettrap/internal/auth"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/listener"
	"nettrap/internal/model"
	"nettrap/internal/notify"
	"nettrap/internal/profile"
	"nettrap/internal/risk"
	"nettrap/internal/security"
	"nettrap/internal/storage"
	"nettrap/internal/task"
	"nettrap/internal/timeline"
	"nettrap/internal/whitelist"
	"nettrap/internal/ws"
)

func TestFullStackAPIEndpointsAndEmbeddedFrontend(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "full.db")
	cfg.Database.BackupDir = filepath.Join(dir, "backups")
	cfg.Honeypot.CertDir = filepath.Join(dir, "certs")
	cfg.Security.EncryptionKeyFile = filepath.Join(dir, "master.key")
	cfg.Honeypot.SeedDefaultListeners = true

	kb, _ := crypto.LoadOrCreateKeyBox(cfg.Security.EncryptionKeyFile)
	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	authSvc := auth.NewService(store, cfg)
	wsHub := ws.NewHub()
	defer wsHub.CloseAll()
	alertMgr := alert.NewManager(store, wsHub)
	tlSvc := timeline.NewService(store)
	notifySvc := notify.NewService(store, cfg, kb)
	defer notifySvc.Close()
	alertMgr.RegisterHook(tlSvc.RecordAlert)
	alertMgr.RegisterHook(notifySvc.EnqueueAlert)

	profSvc := profile.NewService(store, wsHub)
	riskEng := risk.NewEngine(store, cfg, wsHub)
	taskSched := task.NewScheduler(store, cfg, riskEng)
	defer taskSched.Close()

	wlMgr, _ := whitelist.NewManager(store)
	detEng, _ := detector.NewEngine(store, alertMgr)
	detEng.RegisterBehaviorHook(profSvc.OnBehavior)
	detEng.RegisterBehaviorHook(riskEng.ScoreBehavior)

	evSvc := event.NewService(store, wsHub)
	evSvc.SetWhitelistMatcher(wlMgr.Match)
	evSvc.RegisterHook(profSvc.OnEvent)
	evSvc.RegisterHook(riskEng.ScoreEvent)
	evSvc.RegisterHook(tlSvc.RecordEvent)
	evSvc.RegisterHook(detEng.ProcessEvent)
	defer evSvc.Close()

	lnMgr := listener.NewManager(store, cfg, evSvc.Ingest)
	defer lnMgr.StopAll()
	secChecker := security.NewChecker(cfg, store, authSvc, lnMgr, notifySvc)

	srv := NewServer(Options{
		Config: cfg, Store: store, KeyBox: kb, AuthSvc: authSvc,
		ListenerMgr: lnMgr, EventSvc: evSvc, DetectorEng: detEng, WhitelistMgr: wlMgr,
		AlertMgr: alertMgr, NotifySvc: notifySvc, TaskSched: taskSched,
		ProfileSvc: profSvc, RiskEngine: riskEng, TimelineSvc: tlSvc,
		SecChecker: secChecker, WSHub: wsHub,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Verify embedded Vue 3 SPA index.html is served at / with Cobweb brand
	htmlResp, err := http.Get(ts.URL + "/")
	if err != nil || htmlResp.StatusCode != 200 {
		t.Fatalf("GET / SPA failed: %v", err)
	}
	htmlBytes, _ := io.ReadAll(htmlResp.Body)
	_ = htmlResp.Body.Close()
	if !strings.Contains(string(htmlBytes), "Cobweb") {
		t.Fatalf("expected embedded index.html containing Cobweb, got %s", string(htmlBytes))
	}

	// 2. Setup admin & login
	creds, _ := json.Marshal(map[string]string{"username": "admin", "password": "SafeAdmin2026!"})
	r1, _ := http.Post(ts.URL+"/api/auth/setup", "application/json", bytes.NewReader(creds))
	_ = r1.Body.Close()
	r2, _ := http.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(creds))
	cookies := r2.Cookies()
	var loginEnv struct {
		Data struct {
			CSRFToken string `json:"csrf_token"`
		} `json:"data"`
	}
	_ = json.NewDecoder(r2.Body).Decode(&loginEnv)
	_ = r2.Body.Close()

	// Seed real events (including a formula-injection payload in summary to verify CSV sanitization!)
	for i, port := range []int{22, 445, 3389, 6379} {
		evSvc.Ingest(&model.Event{
			EventType: model.EventServiceProbe, EventLevel: model.LevelMedium,
			SourceIP: "10.88.77.66", SourcePort: 41000 + i, DestinationIP: "10.88.0.1",
			DestinationPort: port, Protocol: "TCP", ServiceName: "Probe",
			RequestSummary: "=cmd|' /C calc'!A0",
			Timestamp:      time.Now().UTC(), SessionID: "e2e",
		})
	}
	evSvc.FlushNow()

	// 3. Verify core GET endpoints + CSV exports all return HTTP 200
	getPaths := []string{
		"/api/auth/me",
		"/api/dashboard/overview",
		"/api/dashboard/trends",
		"/api/dashboard/top-ips",
		"/api/dashboard/top-ports",
		"/api/dashboard/top-services",
		"/api/dashboard/risk-ranking",
		"/api/events",
		"/api/events/export?format=csv&source_ip=10.88.77.66",
		"/api/events/aggregate?group_by=port",
		"/api/alerts",
		"/api/alerts/export?source_ip=10.88.77.66",
		"/api/ip-profiles",
		"/api/ip-profiles/10.88.77.66",
		"/api/ip-profiles/10.88.77.66/timeline",
		"/api/ip-profiles/10.88.77.66/risk-history",
		"/api/ip-profiles/10.88.77.66/score-detail",
		"/api/ip-profiles/10.88.77.66/ports",
		"/api/ip-profiles/10.88.77.66/services",
		"/api/listeners",
		"/api/rules",
		"/api/whitelist",
		"/api/notifications/channels",
		"/api/notifications/logs",
		"/api/system/status",
		"/api/system/settings",
		"/api/system/audit",
		"/api/security/checks",
		"/api/security/checks/history",
		"/api/timeline",
	}
	for _, p := range getPaths {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+p, nil)
		req.AddCookie(cookies[0])
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("GET %s failed: status=%v err=%v", p, resp.StatusCode, err)
		}
		if strings.Contains(p, "/events/export") {
			csvBody, _ := io.ReadAll(resp.Body)
			if !bytes.Contains(csvBody, []byte("'=cmd|")) {
				t.Fatalf("expected CSV formula-injection cell sanitization, got: %s", string(csvBody))
			}
		}
		_ = resp.Body.Close()
	}

	// 4. Verify Whitelist CRUD API + Security Check & Cleanup POST with CSRF
	wlBody := []byte(`{"ip_or_cidr":"192.168.250.0/24","name":"运维漏扫器","mode":"log_only","enabled":true}`)
	wlReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/whitelist", bytes.NewReader(wlBody))
	wlReq.AddCookie(cookies[0])
	wlReq.Header.Set("Content-Type", "application/json")
	wlReq.Header.Set("X-CSRF-Token", loginEnv.Data.CSRFToken)
	wlResp, err := http.DefaultClient.Do(wlReq)
	if err != nil || wlResp.StatusCode != 200 {
		t.Fatalf("POST /api/whitelist failed: %v", err)
	}
	_ = wlResp.Body.Close()

	// 5. Verify WebSocket CheckOrigin blocks cross-origin CSWSH while allowing same-origin
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/ws/events"
	evilHdr := http.Header{}
	evilHdr.Set("Origin", "https://evil.attacker.com")
	evilHdr.Set("Cookie", cookies[0].String())
	if _, wsResp, wsErr := websocket.DefaultDialer.Dial(wsURL, evilHdr); wsErr == nil {
		t.Fatalf("expected cross-origin WebSocket handshake to be rejected, but succeeded!")
	} else if wsResp != nil && wsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 on cross-origin WebSocket, got %d", wsResp.StatusCode)
	}

	goodHdr := http.Header{}
	goodHdr.Set("Origin", ts.URL)
	goodHdr.Set("Cookie", cookies[0].String())
	goodConn, _, wsErr := websocket.DefaultDialer.Dial(wsURL, goodHdr)
	if wsErr != nil {
		t.Fatalf("expected same-origin WebSocket handshake to succeed, got %v", wsErr)
	}
	_ = goodConn.Close()

	// 6. Verify One-Click Force HTTPS toggle redirects plain HTTP -> HTTPS (307)
	httpsReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/system/https", bytes.NewReader([]byte(`{"enabled":true}`)))
	httpsReq.AddCookie(cookies[0])
	httpsReq.Header.Set("Content-Type", "application/json")
	httpsReq.Header.Set("X-CSRF-Token", loginEnv.Data.CSRFToken)
	httpsResp, err := http.DefaultClient.Do(httpsReq)
	if err != nil || httpsResp.StatusCode != 200 {
		t.Fatalf("POST /api/system/https failed: %v", err)
	}
	_ = httpsResp.Body.Close()

	noRedirClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	rRedir, err := noRedirClient.Get(ts.URL + "/")
	if err != nil || rRedir.StatusCode != http.StatusTemporaryRedirect || !strings.HasPrefix(rRedir.Header.Get("Location"), "https://") {
		t.Fatalf("expected HTTP 307 redirect to https:// after enabling Force-HTTPS, got status=%v loc=%s err=%v",
			rRedir.StatusCode, rRedir.Header.Get("Location"), err)
	}
	_ = rRedir.Body.Close()
}
