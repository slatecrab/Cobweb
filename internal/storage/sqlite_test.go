package storage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"nettrap/internal/config"
)

func TestOpenMigrateBackupRestore(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "nettrap.db")
	cfg.Database.BackupDir = filepath.Join(dir, "backups")

	store, err := Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	health, err := store.CheckHealth(context.Background())
	if err != nil {
		t.Fatalf("check health: %v", err)
	}
	if !health.Healthy || !strings.EqualFold(health.JournalMode, "wal") {
		t.Fatalf("expected healthy WAL db, got %+v", health)
	}
	if health.TableCounts["listeners"] != int64(len(DefaultListenerTemplates())) {
		t.Fatalf("expected %d default listeners seeded, got %d", len(DefaultListenerTemplates()), health.TableCounts["listeners"])
	}

	if err := store.UpdateSettings(map[string]string{"system_name": "BeforeBackup"}); err != nil {
		t.Fatalf("update settings: %v", err)
	}
	bk, err := store.CreateBackup("unit-test.db")
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}
	if bk.SizeBytes == 0 {
		t.Fatal("expected non-empty backup")
	}

	if err := store.UpdateSettings(map[string]string{"system_name": "AfterBackupMutated"}); err != nil {
		t.Fatalf("mutate settings: %v", err)
	}
	if err := store.RestoreFromBackup(bk.Name); err != nil {
		t.Fatalf("restore backup: %v", err)
	}
	_, kv, err := store.GetSettings()
	if err != nil {
		t.Fatalf("get settings: %v", err)
	}
	if kv["system_name"] != "BeforeBackup" {
		t.Fatalf("expected restored setting BeforeBackup, got %s", kv["system_name"])
	}
}
