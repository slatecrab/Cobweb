package probe

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/listener"
	"nettrap/internal/storage"
)

func TestHubToProbeWebPageSyncAndReset(t *testing.T) {
	dir := t.TempDir()

	// 1. Setup Server Hub
	srvCfg := config.Default()
	srvCfg.Database.Path = filepath.Join(dir, "server.db")
	srvCfg.Honeypot.CertDir = filepath.Join(dir, "srv-certs")
	srvCfg.Honeypot.SeedDefaultListeners = false
	lnFree, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	hubPort := lnFree.Addr().(*net.TCPAddr).Port
	_ = lnFree.Close()

	srvCfg.ProbeHub.BindIP = "127.0.0.1"
	srvCfg.ProbeHub.Port = hubPort
	srvCfg.ProbeHub.TLSEnabled = true

	srvStore, err := storage.Open(srvCfg)
	if err != nil {
		t.Fatalf("open srvStore: %v", err)
	}
	defer srvStore.Close()

	srvAlert := alert.NewManager(srvStore, nil)
	srvDet, _ := detector.NewEngine(srvStore, srvAlert)
	srvEv := event.NewService(srvStore, nil)
	defer srvEv.Close()
	srvLnMgr := listener.NewManager(srvStore, srvCfg, nil)
	srvLnMgr.SetServerRemoteOnlyMode()

	hub := NewHub(srvCfg, srvStore, srvEv, srvAlert, srvDet)
	hubLn, err := hub.Bind()
	if err != nil {
		t.Fatalf("bind hub: %v", err)
	}
	go func() { _ = hub.Serve(hubLn) }()
	defer func() { _ = hub.Shutdown(context.Background()) }()

	// 2. Setup Probe Agent connected via TLS + SHA-256 Pinning
	prbCfg := config.DefaultProbe()
	prbCfg.Database.Path = filepath.Join(dir, "probe.db")
	prbCfg.Probe.ProbeID = "probe-html-sync"
	prbCfg.Probe.ProbeName = "HTMLSyncProbe"
	prbCfg.Probe.ServerAddr = hub.Addr()
	prbCfg.Probe.SharedToken = srvCfg.ProbeHub.SharedToken
	prbCfg.Probe.TLSEnabled = true
	prbCfg.Probe.TLSFingerprint = hub.TLSFingerprint()
	prbCfg.Probe.HeartbeatSeconds = 60
	prbCfg.Honeypot.CertDir = filepath.Join(dir, "prb-certs")
	prbCfg.Honeypot.SeedDefaultListeners = false

	prbStore, err := storage.Open(prbCfg)
	if err != nil {
		t.Fatalf("open prbStore: %v", err)
	}
	defer prbStore.Close()

	prbAlert := alert.NewManager(prbStore, nil)
	prbDet, _ := detector.NewEngine(prbStore, prbAlert)
	prbEv := event.NewService(prbStore, nil)
	defer prbEv.Close()
	prbLnMgr := listener.NewManager(prbStore, prbCfg, prbEv.Ingest)

	agent := NewAgent(prbCfg, prbStore, prbLnMgr, prbEv, prbAlert, prbDet)
	defer agent.Close()
	agent.WaitInitialAttempt(3_000_000_000)

	// Initially no custom page -> ResolveHTMLForPort returns nil (uses built-in default admin login page)
	if got := prbLnMgr.ResolveHTMLForPort(80); len(got) != 0 {
		t.Fatalf("expected nil custom HTML before upload, got %d bytes", len(got))
	}

	// 3. Admin uploads custom HTML on Server -> Probe pulls on next heartbeat
	uploadedHTML := `<!DOCTYPE html><html><head><title>Uploaded Gateway Portal</title></head><body><form method="post" action="/login"><input name="username"/><input type="password" name="password"/></form></body></html>`
	if _, err := srvLnMgr.SaveWebPage(listener.WebScopeGlobal, "gateway-portal.html", uploadedHTML); err != nil {
		t.Fatalf("server SaveWebPage: %v", err)
	}
	if err := agent.SendHeartbeatOnce(context.Background()); err != nil {
		t.Fatalf("SendHeartbeatOnce after upload: %v", err)
	}
	gotSynced := string(prbLnMgr.ResolveHTMLForPort(80))
	if !strings.Contains(gotSynced, "Uploaded Gateway Portal") {
		t.Fatalf("expected synced custom HTML on probe, got: %q", gotSynced)
	}

	// 4. Admin resets to default on Server -> Probe clears custom HTML on next heartbeat
	if err := srvLnMgr.DeleteWebPage(listener.WebScopeGlobal); err != nil {
		t.Fatalf("server DeleteWebPage: %v", err)
	}
	if err := agent.SendHeartbeatOnce(context.Background()); err != nil {
		t.Fatalf("SendHeartbeatOnce after reset: %v", err)
	}
	if gotAfterReset := prbLnMgr.ResolveHTMLForPort(80); len(gotAfterReset) != 0 {
		t.Fatalf("expected probe to revert to default (empty custom slice) after server reset, got: %q", string(gotAfterReset))
	}
}
