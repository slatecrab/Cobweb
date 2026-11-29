package service

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractSubcommandAndDaemonLogWriter(t *testing.T) {
	origArgs := append([]string(nil), os.Args...)
	defer func() { os.Args = origArgs }()

	os.Args = []string{"./nettrap-probe", "stop", "-config", "./probe.yaml"}
	sub := ExtractSubcommand()
	if sub != "stop" || len(os.Args) != 3 || os.Args[1] != "-config" {
		t.Fatalf("ExtractSubcommand mismatch: sub=%q args=%v", sub, os.Args)
	}

	dir := t.TempDir()
	logPath := filepath.Join(dir, "logs", "cobweb-probe.log")
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer rPipe.Close()

	dw, err := newDaemonLogWriter(logPath, wPipe)
	if err != nil {
		t.Fatalf("newDaemonLogWriter: %v", err)
	}
	defer dw.Close()

	_, _ = dw.Write([]byte("INFO starting Cobweb Probe\n"))
	dw.NotifyReady()
	// Subsequent writes after NotifyReady must ONLY go to disk log file, NOT startupPipe
	_, _ = dw.Write([]byte("INFO background heartbeat ok\n"))

	pipeData, _ := io.ReadAll(rPipe)
	if !bytes.Contains(pipeData, []byte("INFO starting Cobweb Probe")) || !bytes.Contains(pipeData, []byte(readySentinel)) {
		t.Fatalf("expected startup log + readySentinel on pipe, got %q", string(pipeData))
	}
	if bytes.Contains(pipeData, []byte("background heartbeat ok")) {
		t.Fatalf("expected post-ready logs detached from terminal pipe, got %q", string(pipeData))
	}

	diskData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read disk log: %v", err)
	}
	if !strings.Contains(string(diskData), "starting Cobweb Probe") || !strings.Contains(string(diskData), "background heartbeat ok") {
		t.Fatalf("expected both startup and post-detach logs persisted on disk, got %q", string(diskData))
	}
}
