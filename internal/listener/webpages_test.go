package listener

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nettrap/internal/config"
	"nettrap/internal/model"
	"nettrap/internal/protocol"
	"nettrap/internal/storage"
)

func TestWebHoneypotDefaultCustomSyncAndSecurity(t *testing.T) {
	// 1. ValidateCustomHTML security checks
	if _, err := protocol.ValidateCustomHTML(""); err == nil {
		t.Fatal("expected empty HTML rejection")
	}
	if _, err := protocol.ValidateCustomHTML("MZ\x90\x00<html>binary</html>"); err == nil {
		t.Fatal("expected binary/NUL rejection")
	}
	if _, err := protocol.ValidateCustomHTML("just plain text without tags"); err == nil {
		t.Fatal("expected non-HTML rejection")
	}
	oversized := "<!DOCTYPE html><html><body>" + strings.Repeat("A", protocol.MaxCustomHTMLBytes+10) + "</body></html>"
	if _, err := protocol.ValidateCustomHTML(oversized); err == nil {
		t.Fatal("expected >512KB HTML rejection")
	}

	// 2. Spin up HTTP and HTTPS honeypot listeners (with CRLF attempt in Banner)
	dir := t.TempDir()
	cfg := config.DefaultProbe()
	cfg.Database.Path = filepath.Join(dir, "probe.db")
	cfg.Honeypot.CertDir = filepath.Join(dir, "certs")
	cfg.Honeypot.SeedDefaultListeners = false
	cfg.Honeypot.ReadTimeoutSeconds = 3
	cfg.Honeypot.WriteTimeoutSeconds = 3

	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	var mu sync.Mutex
	var events []*model.Event
	mgr := NewManager(store, cfg, func(ev *model.Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	mgr.SetProbeIdentity("probe-webtest", "WebTestProbe", "10.0.0.8")
	defer mgr.StopAll()

	httpPort := freePort(t)
	httpsPort := freePort(t)

	_, err = mgr.Create(model.Listener{
		Name: "HTTP Portal", BindIP: "127.0.0.1", Port: httpPort, Protocol: "http",
		ServiceName: "HTTP", Banner: "nginx/1.24.0\r\nX-Injected: bad", Enabled: true, AutoStart: true,
	})
	if err != nil {
		t.Fatalf("create HTTP: %v", err)
	}
	_, err = mgr.Create(model.Listener{
		Name: "HTTPS Portal", BindIP: "127.0.0.1", Port: httpsPort, Protocol: "https",
		ServiceName: "HTTPS", Banner: "openresty/1.21.4", Enabled: true, AutoStart: true,
	})
	if err != nil {
		t.Fatalf("create HTTPS: %v", err)
	}

	httpsClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		Timeout:   3 * time.Second,
	}

	// 3. Default startup serves built-in simulated Admin Login Page + strips CRLF in Server header
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", httpPort))
	if err != nil {
		t.Fatalf("GET default HTTP: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(bodyBytes), "System Management Console") {
		t.Fatalf("expected built-in English admin login HTML by default, got status=%d body=%s", resp.StatusCode, string(bodyBytes))
	}
	if resp.Header.Get("X-Injected") != "" {
		t.Fatalf("CRLF header injection was not stripped: %+v", resp.Header)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff")
	}

	// 4. Upload custom global HTML & verify both HTTP and HTTPS serve it from memory
	customGlobal := `<!DOCTYPE html><html><head><title>OA Custom Login</title></head><body><form method="post" action="/api/auth"><input name="username"/><input type="password" name="password"/></form></body></html>`
	if _, err := mgr.SaveWebPage(WebScopeGlobal, "../evil/path/oa-portal.html", customGlobal); err != nil {
		t.Fatalf("SaveWebPage global: %v", err)
	}

	respHTTPS, err := httpsClient.Get(fmt.Sprintf("https://127.0.0.1:%d/login", httpsPort))
	if err != nil {
		t.Fatalf("GET custom HTTPS: %v", err)
	}
	httpsBody, _ := io.ReadAll(respHTTPS.Body)
	_ = respHTTPS.Body.Close()
	if !strings.Contains(string(httpsBody), "OA Custom Login") {
		t.Fatalf("expected custom global HTML on HTTPS, got: %s", string(httpsBody))
	}

	// 5. Sync from Server (including port-specific override) & reset back to built-in default
	portSpecific := `<!DOCTYPE html><html><head><title>VPN Gateway 443</title></head><body><h1>VPN SSL Login</h1></body></html>`
	err = mgr.ReplaceSyncedWebPagesFromServer([]model.WebHoneypotPage{
		{Scope: "global", FileName: "oa.html", HTMLContent: customGlobal},
		{Scope: fmt.Sprintf("port:%d", httpsPort), FileName: "vpn.html", HTMLContent: portSpecific},
	})
	if err != nil {
		t.Fatalf("ReplaceSyncedWebPagesFromServer: %v", err)
	}
	respPort, err := httpsClient.Get(fmt.Sprintf("https://127.0.0.1:%d/", httpsPort))
	if err != nil {
		t.Fatalf("GET port-specific HTTPS: %v", err)
	}
	portBody, _ := io.ReadAll(respPort.Body)
	_ = respPort.Body.Close()
	if !strings.Contains(string(portBody), "VPN Gateway 443") {
		t.Fatalf("expected port-specific HTML on HTTPS, got: %s", string(portBody))
	}

	// 6. Probe-side path traversal & JSON/form credential redaction check
	travResp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/%%2e%%2e/%%2e%%2e/etc/passwd", httpPort))
	if err != nil {
		t.Fatalf("GET traversal: %v", err)
	}
	_, _ = io.ReadAll(travResp.Body)
	_ = travResp.Body.Close()
	if travResp.StatusCode != 403 {
		t.Fatalf("expected 403 on path traversal, got %d", travResp.StatusCode)
	}

	// Submit JSON password to custom form endpoint
	jsonLogin, err := http.Post(
		fmt.Sprintf("http://127.0.0.1:%d/api/auth", httpPort),
		"application/json",
		strings.NewReader(`{"username":"secadmin","password":"TopSecretRealPassword!2026"}`),
	)
	if err != nil {
		t.Fatalf("POST JSON login: %v", err)
	}
	_, _ = io.ReadAll(jsonLogin.Body)
	_ = jsonLogin.Body.Close()
	if jsonLogin.StatusCode != 401 {
		t.Fatalf("expected 401 on login attempt, got %d", jsonLogin.StatusCode)
	}

	// Reset all custom pages -> reverts immediately to built-in default login page
	if err := mgr.ReplaceSyncedWebPagesFromServer([]model.WebHoneypotPage{}); err != nil {
		t.Fatalf("reset synced pages: %v", err)
	}
	respReset, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", httpPort))
	if err != nil {
		t.Fatalf("GET after reset: %v", err)
	}
	resetBody, _ := io.ReadAll(respReset.Body)
	_ = respReset.Body.Close()
	if !strings.Contains(string(resetBody), "System Management Console") {
		t.Fatalf("expected revert to default English login page, got: %s", string(resetBody))
	}

	// Verify captured events have AuthUsername="secadmin" and NEVER leak TopSecretRealPassword!2026
	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	foundAuth := false
	for _, ev := range events {
		if strings.Contains(ev.RawDataSummary, "TopSecretRealPassword!2026") || strings.Contains(ev.RequestSummary, "TopSecretRealPassword!2026") {
			t.Fatalf("CRITICAL: plaintext JSON password leaked in event: %+v", ev)
		}
		if ev.AuthUsername == "secadmin" && ev.AuthAttempts == 1 {
			foundAuth = true
		}
	}
	if !foundAuth {
		t.Fatalf("expected captured AuthUsername=secadmin with AuthAttempts=1 in events")
	}
}
