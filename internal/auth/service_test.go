package auth

import (
	"errors"
	"path/filepath"
	"testing"

	"nettrap/internal/config"
	"nettrap/internal/storage"
)

func TestSetupLoginLockoutAndPasswordChange(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "auth.db")
	cfg.Server.LoginMaxFailures = 3

	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	svc := NewService(store, cfg)
	inited, err := svc.IsInitialized()
	if err != nil || inited {
		t.Fatalf("expected uninitialized, got inited=%v err=%v", inited, err)
	}

	if _, err := svc.Login("admin", "Admin2026!", "127.0.0.1", "GoTest"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("expected ErrNotInitialized, got %v", err)
	}

	_, err = svc.SetupInitialAdmin("secadmin", "SecAdmin2026!", "127.0.0.1")
	if err != nil {
		t.Fatalf("SetupInitialAdmin: %v", err)
	}
	if _, err := svc.SetupInitialAdmin("secadmin2", "SecAdmin2026!", "127.0.0.1"); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("expected ErrAlreadyInitialized, got %v", err)
	}

	res, err := svc.Login("secadmin", "SecAdmin2026!", "127.0.0.1", "GoTest")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	u, sess, err := svc.ValidateSession(res.RawToken)
	if err != nil || u.Username != "secadmin" || sess.CSRFToken == "" {
		t.Fatalf("ValidateSession failed: u=%+v sess=%+v err=%v", u, sess, err)
	}

	if err := svc.ChangePassword(u.ID, "SecAdmin2026!", "NewSecPass2026#", res.RawToken, "127.0.0.1"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if _, err := svc.Login("secadmin", "SecAdmin2026!", "10.0.0.2", "GoTest"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected old password rejected, got %v", err)
	}

	// Test account lockout after 3 consecutive failures
	_, _ = svc.Login("secadmin", "bad1", "10.0.0.3", "GoTest")
	_, _ = svc.Login("secadmin", "bad2", "10.0.0.3", "GoTest")
	if _, err := svc.Login("secadmin", "bad3", "10.0.0.3", "GoTest"); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("expected ErrAccountLocked on 3rd failure, got %v", err)
	}
}
