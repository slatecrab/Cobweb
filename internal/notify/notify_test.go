package notify

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

func TestDingTalkFeishuWebhookSSRFAndRetry(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "notify.db")

	kb, _ := crypto.LoadOrCreateKeyBox(filepath.Join(dir, "master.key"))
	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	// 1. Default config MUST block SSRF to 127.0.0.1 / 169.254.169.254 / 192.168.1.1!
	strictSvc := NewService(store, cfg, kb)
	defer strictSvc.Close()
	if err := strictSvc.ValidateWebhookURL("http://127.0.0.1:9999/hook"); err == nil {
		t.Fatal("expected SSRF block on 127.0.0.1 by default")
	}
	if err := strictSvc.ValidateWebhookURL("http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatal("expected SSRF block on cloud metadata IP")
	}

	// 2. Allow test mock receiver host via WebhookAllowedHosts to test real DingTalk, Feishu & Retry
	var attempts atomic.Int32
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		// First request simulates HTTP 500 failure; subsequent requests succeed
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("temporary upstream error"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer mockSrv.Close()

	cfgAllowed := config.Default()
	cfgAllowed.Database.Path = cfg.Database.Path
	cfgAllowed.Security.WebhookAllowedHosts = []string{"127.0.0.1"}

	svc := NewService(store, cfgAllowed, kb)
	defer svc.Close()

	dingCh, err := svc.CreateChannel(ChannelInput{
		Name:            "钉钉安全运营群",
		ChannelType:     "dingtalk",
		WebhookURL:      mockSrv.URL + "/robot/send?access_token=abcdef1234567890",
		Secret:          "SEC_dingtalk_secret_key",
		Enabled:         true,
		CooldownSeconds: 0,
	})
	if err != nil {
		t.Fatalf("create dingtalk channel: %v", err)
	}
	if !dingCh.HasSecret || dingCh.WebhookURL == mockSrv.URL+"/robot/send?access_token=abcdef1234567890" {
		t.Fatalf("expected secret encrypted & URL masked, got %+v", dingCh)
	}

	feishuCh, err := svc.CreateChannel(ChannelInput{
		Name:            "飞书应急响应群",
		ChannelType:     "feishu",
		WebhookURL:      mockSrv.URL + "/open-apis/bot/v2/hook/999988887777",
		Secret:          "feishu_sign_secret",
		Enabled:         true,
		CooldownSeconds: 0,
	})
	if err != nil {
		t.Fatalf("create feishu channel: %v", err)
	}

	// First test call hits HTTP 500 -> recorded as retrying/failed; manual RetryLog succeeds!
	alertMgr := alert.NewManager(store, nil)
	alertMgr.RegisterHook(svc.EnqueueAlert)

	al, _, err := alertMgr.CreateOrAggregate(alert.TriggerInput{
		Title: "多端口扫描告警", Level: model.LevelHigh, SourceIP: "10.20.30.40",
		DestinationIP: "10.20.0.1", DestinationPort: 22, Ports: []int{22, 445, 6379},
		Services: []string{"SSH", "SMB", "Redis"}, EventType: model.EventMultiPortScan,
		RuleID: 1, RuleName: "多端口扫描检测", RiskScore: 60, Summary: "多端口探测",
	})
	if err != nil || al == nil {
		t.Fatalf("create alert: %v", err)
	}

	// Wait briefly for async queue delivery
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logs, total, _ := svc.ListLogs(1, 20, "")
		if total >= 2 && logs[0].Status != "pending" && logs[1].Status != "pending" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	logs, total, err := svc.ListLogs(1, 20, "")
	if err != nil || total < 2 {
		t.Fatalf("expected >= 2 notification logs, got total=%d err=%v", total, err)
	}

	// Find the failed/retrying log and verify manual retry turns it into 'success'
	retriedOne := false
	for _, l := range logs {
		if l.Status == "retrying" || l.Status == "failed" {
			after, err := svc.RetryLog(l.ID)
			if err != nil || after.Status != "success" {
				t.Fatalf("expected manual retry success, got %+v err=%v", after, err)
			}
			retriedOne = true
		}
	}
	if !retriedOne {
		t.Fatalf("expected first delivery failure recorded and retried, logs=%+v", logs)
	}

	// Also verify SendTest on Feishu
	testLog, err := svc.SendTest(feishuCh.ID)
	if err != nil || testLog.Status != "success" {
		t.Fatalf("expected feishu SendTest success, got %+v err=%v", testLog, err)
	}
}

func TestSMTPEmailNotificationAuthLoginAndHTMLDelivery(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "smtp-notify.db")
	cfg.Security.WebhookAllowedHosts = []string{"127.0.0.1"}

	kb, _ := crypto.LoadOrCreateKeyBox(filepath.Join(dir, "master.key"))
	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	// Spin up an in-process SMTP mock server advertising AUTH LOGIN (like 163/QQ/Exchange)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	var receivedData atomic.Value
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		writeLine := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }

		writeLine("220 smtp.mock.local ESMTP CobwebTest")
		for {
			line, rErr := br.ReadString('\n')
			if rErr != nil {
				return
			}
			cmd := strings.TrimSpace(line)
			upper := strings.ToUpper(cmd)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				writeLine("250-smtp.mock.local")
				writeLine("250 AUTH LOGIN")
			case strings.HasPrefix(upper, "AUTH LOGIN"):
				writeLine("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				_, _ = br.ReadString('\n')
				writeLine("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				_, _ = br.ReadString('\n')
				writeLine("235 2.7.0 Authentication successful")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				writeLine("250 2.1.0 OK")
			case strings.HasPrefix(upper, "RCPT TO:"):
				writeLine("250 2.1.5 OK")
			case upper == "DATA":
				writeLine("354 End data with <CR><LF>.<CR><LF>")
				var msgBuf strings.Builder
				for {
					dl, dErr := br.ReadString('\n')
					if dErr != nil || strings.TrimRight(dl, "\r\n") == "." {
						break
					}
					msgBuf.WriteString(dl)
				}
				receivedData.Store(msgBuf.String())
				writeLine("250 2.0.0 OK queued")
			case upper == "QUIT":
				writeLine("221 Bye")
				return
			default:
				writeLine("250 OK")
			}
		}
	}()

	svc := NewService(store, cfg, kb)
	defer svc.Close()

	emailCh, err := svc.CreateChannel(ChannelInput{
		Name:        "家庭告警邮箱",
		ChannelType: "email",
		Secret:      "qq_smtp_auth_code_secret",
		Headers: map[string]string{
			"smtp_host": "127.0.0.1",
			"smtp_port": strconv.Itoa(port),
			"smtp_tls":  "none",
			"smtp_user": "homelab@example.com",
			"smtp_to":   "owner@example.com, backup@example.com",
		},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create email channel failed: %v", err)
	}
	if !emailCh.HasSecret || !strings.Contains(emailCh.MaskedURL, "owner@example.com") {
		t.Fatalf("unexpected email channel meta: %+v", emailCh)
	}

	logRes, err := svc.SendTest(emailCh.ID)
	if err != nil || logRes.Status != "success" || logRes.HTTPStatus != 250 {
		t.Fatalf("expected SMTP SendTest success (250), got %+v err=%v", logRes, err)
	}

	rawMail, _ := receivedData.Load().(string)
	if !strings.Contains(rawMail, "To: owner@example.com, backup@example.com") || !strings.Contains(rawMail, "Content-Type: text/html; charset=UTF-8") {
		t.Fatalf("unexpected MIME email content:\n%s", rawMail)
	}
}

func TestBarkTelegramNtfyAndGotifyChannels(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "providers-notify.db")

	kb, _ := crypto.LoadOrCreateKeyBox(filepath.Join(dir, "master.key"))
	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	type capturedReq struct {
		Path   string
		Auth   string
		Gotify string
		Body   map[string]any
	}
	var mu sync.Mutex
	captured := map[string]capturedReq{}

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var bodyMap map[string]any
		_ = json.Unmarshal(raw, &bodyMap)
		mu.Lock()
		captured[r.URL.Path] = capturedReq{
			Path:   r.URL.Path,
			Auth:   r.Header.Get("Authorization"),
			Gotify: r.Header.Get("X-Gotify-Key"),
			Body:   bodyMap,
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer mockSrv.Close()

	svc := NewService(store, cfg, kb)
	defer svc.Close()

	// Note: cfg.Security.WebhookAllowPrivateNetwork is FALSE here, so we also verify per-channel allow_lan="true" works for local NAS IP 127.0.0.1!
	barkCh, err := svc.CreateChannel(ChannelInput{
		Name: "iPhone Bark", ChannelType: "bark", Secret: "my_bark_device_key_123",
		Headers: map[string]string{"bark_server": mockSrv.URL, "bark_level": "critical", "allow_lan": "true"},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create bark: %v", err)
	}
	tgCh, err := svc.CreateChannel(ChannelInput{
		Name: "Telegram 告警机器人", ChannelType: "telegram", Secret: "bot123456:ABCDEF_SECRET",
		Headers: map[string]string{"tg_api_base": mockSrv.URL, "tg_chat_id": "-100998877", "allow_lan": "true"},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create telegram: %v", err)
	}
	ntfyCh, err := svc.CreateChannel(ChannelInput{
		Name: "家庭 ntfy", ChannelType: "ntfy", Secret: "tk_ntfy_secret_999",
		Headers: map[string]string{"ntfy_server": mockSrv.URL, "ntfy_topic": "home-nas-alert", "allow_lan": "true"},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create ntfy: %v", err)
	}
	gotifyCh, err := svc.CreateChannel(ChannelInput{
		Name: "NAS Gotify", ChannelType: "gotify", Secret: "gotify_app_token_xyz",
		Headers: map[string]string{"gotify_server": mockSrv.URL, "allow_lan": "true"},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create gotify: %v", err)
	}

	for _, ch := range []*model.NotificationChannel{barkCh, tgCh, ntfyCh, gotifyCh} {
		logItem, err := svc.SendTest(ch.ID)
		if err != nil || logItem.Status != "success" {
			t.Fatalf("SendTest failed for %s: log=%+v err=%v", ch.ChannelType, logItem, err)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if captured["/push"].Body["device_key"] != "my_bark_device_key_123" || captured["/push"].Body["level"] != "critical" {
		t.Fatalf("unexpected Bark payload: %+v", captured["/push"])
	}
	if captured["/bot123456:ABCDEF_SECRET/sendMessage"].Body["chat_id"] != "-100998877" {
		t.Fatalf("unexpected Telegram payload: %+v", captured["/bot123456:ABCDEF_SECRET/sendMessage"])
	}
	if captured["/"].Auth != "Bearer tk_ntfy_secret_999" || captured["/"].Body["topic"] != "home-nas-alert" {
		t.Fatalf("unexpected ntfy payload: %+v", captured["/"])
	}
	if captured["/message"].Gotify != "gotify_app_token_xyz" {
		t.Fatalf("unexpected Gotify request: %+v", captured["/message"])
	}
}
