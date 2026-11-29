package probe

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/listener"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

func TestOneClickProbePackagingTokensAndCrossOSArchives(t *testing.T) {
	dir := t.TempDir()

	// Create simulated pre-compiled binaries in BinariesDir so test is self-contained in any CI environment
	binDir := filepath.Join(dir, "probes-bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}
	for _, name := range []string{
		"nettrap-probe-windows-amd64.exe",
		"nettrap-probe-linux-amd64",
		"nettrap-probe-linux-arm64",
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("MOCK_BINARY_"+name), 0755); err != nil {
			t.Fatalf("write mock binary %s: %v", name, err)
		}
	}

	srvCfg := config.Default()
	srvCfg.Database.Path = filepath.Join(dir, "server.db")
	srvCfg.Honeypot.SeedDefaultListeners = false
	srvCfg.ProbeHub.SharedToken = "master-fallback-secret"
	srvCfg.ProbeHub.BinariesDir = binDir

	srvStore, err := storage.Open(srvCfg)
	if err != nil {
		t.Fatalf("open server store: %v", err)
	}
	defer srvStore.Close()

	srvAlert := alert.NewManager(srvStore, nil)
	srvDet, _ := detector.NewEngine(srvStore, srvAlert)
	srvEv := event.NewService(srvStore, nil)
	defer srvEv.Close()

	hub := NewHub(srvCfg, srvStore, srvEv, srvAlert, srvDet)
	hubHTTP := httptest.NewUnstartedServer(hub.httpSrv.Handler)
	hubHTTP.TLS = hub.TLSConfig()
	hubHTTP.StartTLS()
	defer hubHTTP.Close()
	defer func() { _ = hub.Shutdown(context.Background()) }()
	serverAddr := strings.TrimPrefix(hubHTTP.URL, "https://")

	// 1. Verify ListAvailableBinaries detects all 3 targets (windows-amd64, linux-amd64, linux-arm64)
	avail := hub.ListAvailableBinaries()
	if len(avail) != 3 {
		t.Fatalf("expected 3 target platforms, got %d", len(avail))
	}
	for _, b := range avail {
		if !b.Available || b.SizeBytes == 0 {
			t.Fatalf("expected binary target %s to be available, got %+v", b.Target, b)
		}
	}

	// 2. Build Windows x64 (.zip) package with customized listener ports
	var winZipBuf bytes.Buffer
	customListeners := []config.ListenerPreset{
		{Name: "Win-RDP-Trap", BindIP: "0.0.0.0", Port: 3389, Protocol: "rdp", ServiceName: "RDP", Enabled: true},
		{Name: "Win-SMB-Trap", BindIP: "0.0.0.0", Port: 445, Protocol: "smb", ServiceName: "SMB", Enabled: true},
		{Name: "Win-Web-Trap", BindIP: "0.0.0.0", Port: 8080, Protocol: "http", ServiceName: "HTTP", Enabled: false},
	}
	winFile, winCT, winToken, err := hub.BuildProbeArchive(&winZipBuf, PackageSpec{
		Target:     "windows-amd64",
		ServerAddr: serverAddr,
		ProbeID:    "probe-win2012-dc",
		ProbeName:  "域控旁路蜜罐-Win2012",
		Region:     "核心域控区",
		BindIP:     "0.0.0.0",
		Listeners:  customListeners,
	})
	if err != nil {
		t.Fatalf("BuildProbeArchive windows-amd64 failed: %v", err)
	}
	if winFile != "nettrap-probe-windows-amd64.zip" || winCT != "application/zip" || !strings.HasPrefix(winToken, "ntk_") {
		t.Fatalf("unexpected windows archive meta: file=%s ct=%s token=%s", winFile, winCT, winToken)
	}

	zr, err := zip.NewReader(bytes.NewReader(winZipBuf.Bytes()), int64(winZipBuf.Len()))
	if err != nil {
		t.Fatalf("open windows zip: %v", err)
	}
	zipEntries := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", f.Name, err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		zipEntries[f.Name] = b
	}
	for _, mustHave := range []string{
		"nettrap-probe/nettrap-probe.exe",
		"nettrap-probe/probe.yaml",
		"nettrap-probe/start-probe.bat",
		"nettrap-probe/install-service.bat",
		"nettrap-probe/uninstall-service.bat",
		"nettrap-probe/README.txt",
	} {
		if _, ok := zipEntries[mustHave]; !ok {
			t.Fatalf("windows zip missing required file %s", mustHave)
		}
	}
	if !bytes.Contains(zipEntries["nettrap-probe/probe.yaml"], []byte("\r\n")) {
		t.Fatalf("expected Windows probe.yaml to use CRLF line endings for Win2012 Notepad compatibility")
	}
	if bytes.Contains(zipEntries["nettrap-probe/probe.yaml"], []byte("\nserver:")) || bytes.Contains(zipEntries["nettrap-probe/probe.yaml"], []byte("probe_hub:")) {
		t.Fatalf("expected packaged probe.yaml to omit server and probe_hub blocks, got:\n%s", string(zipEntries["nettrap-probe/probe.yaml"]))
	}

	// Load generated probe.yaml through config.LoadForRole(..., "probe") (exact CLI startup path, including Validate!)
	winYamlPath := filepath.Join(dir, "packaged-probe.yaml")
	if err := os.WriteFile(winYamlPath, zipEntries["nettrap-probe/probe.yaml"], 0600); err != nil {
		t.Fatalf("write packaged-probe.yaml: %v", err)
	}
	loadedCfg, err := config.LoadForRole(winYamlPath, "probe")
	if err != nil {
		t.Fatalf("config.LoadForRole on packaged probe.yaml failed: %v", err)
	}
	parsedCfg := *loadedCfg
	if parsedCfg.Probe.SharedToken != winToken || parsedCfg.Probe.ServerAddr != serverAddr || len(parsedCfg.Honeypot.Listeners) != 3 {
		t.Fatalf("parsed probe.yaml mismatch: %+v", parsedCfg.Probe)
	}

	// Also verify legacy probe.yaml containing server.port: 0 still loads cleanly without error
	legacyYamlPath := filepath.Join(dir, "legacy-probe.yaml")
	legacyYaml := "role: probe\nserver:\n  port: 0\nprobe:\n  server_addr: 127.0.0.1:50006\ndatabase:\n  path: ./probe-data/probe.db\n"
	_ = os.WriteFile(legacyYamlPath, []byte(legacyYaml), 0600)
	if _, legacyErr := config.LoadForRole(legacyYamlPath, "probe"); legacyErr != nil {
		t.Fatalf("legacy probe.yaml with server.port=0 should pass LoadForRole('probe'), got: %v", legacyErr)
	}

	// Open a Probe store using the packaged config (redirecting DB path into TempDir) and test end-to-end sync + custom listener seeding!
	parsedCfg.Database.Path = filepath.Join(dir, "win-probe.db")
	parsedCfg.Database.BackupDir = filepath.Join(dir, "win-backups")
	parsedCfg.Honeypot.CertDir = filepath.Join(dir, "win-certs")
	parsedCfg.Probe.ProbeIDFile = filepath.Join(dir, "win-probe.id")

	pStore, err := storage.Open(&parsedCfg)
	if err != nil {
		t.Fatalf("open packaged probe store: %v", err)
	}
	defer pStore.Close()

	pAlert := alert.NewManager(pStore, nil)
	pDet, _ := detector.NewEngine(pStore, pAlert)
	pEv := event.NewService(pStore, nil)
	defer pEv.Close()
	pLn := listener.NewManager(pStore, &parsedCfg, pEv.Ingest)
	defer pLn.StopAll()

	seededListeners, err := pLn.List()
	if err != nil || len(seededListeners) != 3 {
		t.Fatalf("expected 3 custom listeners seeded from probe.yaml, got %d err=%v", len(seededListeners), err)
	}

	pAgent := NewAgent(&parsedCfg, pStore, pLn, pEv, pAlert, pDet)
	defer pAgent.Close()

	ctx := context.Background()
	if err := pAgent.SendHeartbeatOnce(ctx); err != nil {
		t.Fatalf("probe heartbeat with issued ntk_ token failed: %v", err)
	}
	pEv.Ingest(&model.Event{
		EventType:       model.EventRDPProbe,
		EventLevel:      model.LevelHigh,
		SourceIP:        "10.20.30.40",
		SourcePort:      55123,
		DestinationPort: 3389,
		Protocol:        "RDP",
		ServiceName:     "RDP",
		Timestamp:       time.Now().UTC(),
		SessionID:       "win2012-rdp",
	})
	pEv.FlushNow()
	if ne, _, err := pAgent.SyncPendingOnce(ctx); err != nil || ne != 1 {
		t.Fatalf("expected 1 event synced using ntk_ token, got ne=%d err=%v", ne, err)
	}

	// 3. Build Linux x86_64 (.tar.gz) package and verify POSIX file modes (0755 binary/scripts, 0600 probe.yaml)
	var linTarBuf bytes.Buffer
	linFile, linCT, linToken, err := hub.BuildProbeArchive(&linTarBuf, PackageSpec{
		Target:     "linux-amd64",
		ServerAddr: serverAddr,
		ProbeName:  "Linux生产网探针",
		Region:     "Prod-K8s",
	})
	if err != nil {
		t.Fatalf("BuildProbeArchive linux-amd64 failed: %v", err)
	}
	if linFile != "nettrap-probe-linux-amd64.tar.gz" || linCT != "application/gzip" || !strings.HasPrefix(linToken, "ntk_") {
		t.Fatalf("unexpected linux archive meta: file=%s ct=%s token=%s", linFile, linCT, linToken)
	}
	gzr, err := gzip.NewReader(&linTarBuf)
	if err != nil {
		t.Fatalf("open gzip: %v", err)
	}
	tr := tar.NewReader(gzr)
	tarModes := map[string]int64{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		tarModes[hdr.Name] = hdr.Mode & 0777
	}
	_ = gzr.Close()
	if tarModes["nettrap-probe/nettrap-probe"] != 0755 {
		t.Fatalf("expected linux binary mode 0755, got %o", tarModes["nettrap-probe/nettrap-probe"])
	}
	if tarModes["nettrap-probe/probe.yaml"] != 0600 {
		t.Fatalf("expected linux probe.yaml mode 0600, got %o", tarModes["nettrap-probe/probe.yaml"])
	}
	if tarModes["nettrap-probe/install-service.sh"] != 0755 {
		t.Fatalf("expected install-service.sh mode 0755, got %o", tarModes["nettrap-probe/install-service.sh"])
	}

	// 4. Verify Token Listing, Usage Counting, Rejection of Bogus Token, and Immediate Revocation!
	if hub.ValidateProbeToken("ntk_bogus_invalid_token_123456") {
		t.Fatalf("expected bogus token to be rejected")
	}
	tokens, err := hub.ListProbeTokens()
	if err != nil || len(tokens) != 2 {
		t.Fatalf("expected 2 issued tokens listed, got %d err=%v", len(tokens), err)
	}
	var winTokenID int64
	for _, tk := range tokens {
		if tk.OSArch == "windows-amd64" {
			winTokenID = tk.ID
			if tk.UsedCount == 0 {
				t.Fatalf("expected windows token used_count > 0 after heartbeat+ingest, got 0")
			}
		}
	}
	if err := hub.RevokeProbeToken(winTokenID); err != nil {
		t.Fatalf("revoke token: %v", err)
	}
	if hub.ValidateProbeToken(winToken) {
		t.Fatalf("expected revoked token to be immediately rejected")
	}
	if err := pAgent.SendHeartbeatOnce(ctx); err == nil {
		t.Fatalf("expected probe heartbeat to fail with 401 after token revocation")
	}
}
