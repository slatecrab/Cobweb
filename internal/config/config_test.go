package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultAndLoad(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "nettrap.yaml")
	content := `
server:
  bind_ip: "127.0.0.1"
  port: 18090
database:
  path: "` + filepath.ToSlash(filepath.Join(dir, "test.db")) + `"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Server.Port != 18090 {
		t.Fatalf("expected port 18090, got %d", cfg.Server.Port)
	}
	if cfg.Server.BindIP != "127.0.0.1" {
		t.Fatalf("expected bind_ip 127.0.0.1, got %s", cfg.Server.BindIP)
	}
	if cfg.Retention.EventDays != 30 || cfg.Retention.AlertDays != 90 || cfg.Retention.AuditDays != 180 {
		t.Fatalf("unexpected default retention: %+v", cfg.Retention)
	}
}
