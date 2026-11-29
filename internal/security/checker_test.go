package security

import (
	"context"
	"path/filepath"
	"testing"

	"nettrap/internal/auth"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/listener"
	"nettrap/internal/notify"
	"nettrap/internal/storage"
)

func TestSecurityChecker20ItemsRiskDetectionAndHistory(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Server.BindIP = "0.0.0.0" // Intentionally insecure wildcard bind to verify 'risk' detection!
	cfg.Database.Path = filepath.Join(dir, "sec.db")
	cfg.Security.EncryptionKeyFile = filepath.Join(dir, "master.key")
	cfg.Honeypot.SeedDefaultListeners = false

	kb, _ := crypto.LoadOrCreateKeyBox(cfg.Security.EncryptionKeyFile)
	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	authSvc := auth.NewService(store, cfg)
	lnMgr := listener.NewManager(store, cfg, nil)
	ntSvc := notify.NewService(store, cfg, kb)
	defer ntSvc.Close()

	checker := NewChecker(cfg, store, authSvc, lnMgr, ntSvc)
	rep, err := checker.Run(context.Background())
	if err != nil {
		t.Fatalf("checker.Run: %v", err)
	}
	if len(rep.Items) != 20 {
		t.Fatalf("expected 20 security check items, got %d", len(rep.Items))
	}
	if rep.Summary["risk"] < 2 {
		t.Fatalf("expected wildcard bind_ip + uninitialized admin flagged as risk, got summary=%+v", rep.Summary)
	}

	hist, err := checker.ListHistory(10)
	if err != nil || len(hist) != 1 {
		t.Fatalf("expected 1 check batch in history, got %d err=%v", len(hist), err)
	}
}
