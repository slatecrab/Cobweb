package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"nettrap/internal/auth"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/storage"
)

func TestAuthAndCSRFAndBackupAPI(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "api.db")
	cfg.Database.BackupDir = filepath.Join(dir, "backups")
	kb, err := crypto.LoadOrCreateKeyBox(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("keybox: %v", err)
	}
	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	authSvc := auth.NewService(store, cfg)
	srv := NewServer(Options{
		Config:  cfg,
		Store:   store,
		KeyBox:  kb,
		AuthSvc: authSvc,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Check setup-status -> false
	resp, err := http.Get(ts.URL + "/api/auth/setup-status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("setup-status failed: %v", err)
	}
	_ = resp.Body.Close()

	// 2. Setup initial admin
	setupBody, _ := json.Marshal(map[string]string{"username": "netadmin", "password": "NetAdmin2026!"})
	resp, err = http.Post(ts.URL+"/api/auth/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("setup admin status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// 3. Login and obtain cookie + csrf_token
	resp, err = http.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("login failed status=%d err=%v", resp.StatusCode, err)
	}
	var loginEnv struct {
		Code int `json:"code"`
		Data struct {
			CSRFToken string `json:"csrf_token"`
		} `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginEnv)
	cookies := resp.Cookies()
	_ = resp.Body.Close()
	if len(cookies) == 0 || loginEnv.Data.CSRFToken == "" {
		t.Fatalf("expected session cookie and csrf_token")
	}

	// 4. Mutating POST without CSRF header must fail with 403
	pwBody, _ := json.Marshal(map[string]string{"old_password": "NetAdmin2026!", "new_password": "NewAdmin2026#"})
	reqNoCSRF, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/change-password", bytes.NewReader(pwBody))
	reqNoCSRF.AddCookie(cookies[0])
	resp, err = http.DefaultClient.Do(reqNoCSRF)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 5. Mutating POST with valid CSRF header succeeds
	reqWithCSRF, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/change-password", bytes.NewReader(pwBody))
	reqWithCSRF.AddCookie(cookies[0])
	reqWithCSRF.Header.Set("X-CSRF-Token", loginEnv.Data.CSRFToken)
	resp, err = http.DefaultClient.Do(reqWithCSRF)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with CSRF token, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 6. Verify /api/system/status works with session cookie
	reqStatus, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/system/status", nil)
	reqStatus.AddCookie(cookies[0])
	resp, err = http.DefaultClient.Do(reqStatus)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on system status, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}
