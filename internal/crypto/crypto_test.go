package crypto

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestPasswordAndKeyBoxAndCert(t *testing.T) {
	if err := ValidatePasswordStrength("short1"); err == nil {
		t.Fatal("expected short password error")
	}
	if err := ValidatePasswordStrength("12345678"); err == nil {
		t.Fatal("expected weak password error")
	}
	if err := ValidatePasswordStrength("SafePass2026!"); err != nil {
		t.Fatalf("unexpected valid password error: %v", err)
	}

	hash, err := HashPassword("SafePass2026!")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !CheckPassword(hash, "SafePass2026!") {
		t.Fatal("expected CheckPassword true")
	}
	if CheckPassword(hash, "WrongPass2026!") {
		t.Fatal("expected CheckPassword false")
	}

	dir := t.TempDir()
	kb, err := LoadOrCreateKeyBox(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyBox: %v", err)
	}
	enc, err := kb.Encrypt("SEC_dingtalk_secret_123")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if enc == "SEC_dingtalk_secret_123" {
		t.Fatal("secret must not be plaintext")
	}
	dec, err := kb.Decrypt(enc)
	if err != nil || dec != "SEC_dingtalk_secret_123" {
		t.Fatalf("decrypt mismatch: %s, err=%v", dec, err)
	}

	redacted := RedactText("username=root&password=MySecretPassword123", 512)
	if strings.Contains(redacted, "MySecretPassword123") {
		t.Fatalf("expected password redacted, got %s", redacted)
	}

	certPath, keyPath, err := EnsureSelfSignedCert(filepath.Join(dir, "certs"), "portal.corp.local")
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert: %v", err)
	}
	meta, err := InspectCert(certPath, keyPath)
	if err != nil {
		t.Fatalf("InspectCert: %v", err)
	}
	if meta.IsExpired || meta.DaysLeft < 300 {
		t.Fatalf("unexpected cert meta: %+v", meta)
	}
}
