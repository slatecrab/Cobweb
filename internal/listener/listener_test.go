package listener

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"nettrap/internal/config"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestListenerLifecyclePortConflictAndAllProtocols(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "listener.db")
	cfg.Honeypot.CertDir = filepath.Join(dir, "certs")
	cfg.Honeypot.SeedDefaultListeners = false
	cfg.Honeypot.ReadTimeoutSeconds = 2
	cfg.Honeypot.WriteTimeoutSeconds = 2
	cfg.Honeypot.MaxSessionSeconds = 5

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
	defer mgr.StopAll()

	// 1. Test Port Conflict detection
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer occupiedLn.Close()
	conflictPort := occupiedLn.Addr().(*net.TCPAddr).Port

	conflictItem, err := mgr.Create(model.Listener{
		Name: "Conflict HTTP", BindIP: "127.0.0.1", Port: conflictPort, Protocol: "http", ServiceName: "HTTP", Enabled: true, AutoStart: false,
	})
	if err != nil {
		t.Fatalf("create conflict listener: %v", err)
	}
	if err := mgr.Start(conflictItem.ID); err == nil {
		t.Fatal("expected port conflict error")
	}
	gotConflict, _ := mgr.Get(conflictItem.ID)
	if gotConflict.Status != model.ListenerPortConflict {
		t.Fatalf("expected status %s, got %s (%s)", model.ListenerPortConflict, gotConflict.Status, gotConflict.LastError)
	}

	// 2. HTTP Web scan & HTTPS TLS probe & Nacos 8848 probe
	httpPort := freePort(t)
	httpsPort := freePort(t)
	nacosPort := freePort(t)
	sshPort := freePort(t)
	ftpPort := freePort(t)
	redisPort := freePort(t)
	smbPort := freePort(t)
	rdpPort := freePort(t)
	mssqlPort := freePort(t)
	mysqlPort := freePort(t)
	pgPort := freePort(t)
	oraclePort := freePort(t)

	specs := []model.Listener{
		{Name: "HTTP", BindIP: "127.0.0.1", Port: httpPort, Protocol: "http", ServiceName: "HTTP", Enabled: true, AutoStart: true},
		{Name: "HTTPS", BindIP: "127.0.0.1", Port: httpsPort, Protocol: "https", ServiceName: "HTTPS", Enabled: true, AutoStart: true},
		{Name: "Nacos", BindIP: "127.0.0.1", Port: nacosPort, Protocol: "nacos", ServiceName: "Nacos", Enabled: true, AutoStart: true},
		{Name: "SSH", BindIP: "127.0.0.1", Port: sshPort, Protocol: "ssh", ServiceName: "SSH", Enabled: true, AutoStart: true},
		{Name: "FTP", BindIP: "127.0.0.1", Port: ftpPort, Protocol: "ftp", ServiceName: "FTP", Enabled: true, AutoStart: true},
		{Name: "Redis", BindIP: "127.0.0.1", Port: redisPort, Protocol: "redis", ServiceName: "Redis", Enabled: true, AutoStart: true},
		{Name: "SMB", BindIP: "127.0.0.1", Port: smbPort, Protocol: "smb", ServiceName: "SMB", Enabled: true, AutoStart: true},
		{Name: "RDP", BindIP: "127.0.0.1", Port: rdpPort, Protocol: "rdp", ServiceName: "RDP", Enabled: true, AutoStart: true},
		{Name: "MSSQL", BindIP: "127.0.0.1", Port: mssqlPort, Protocol: "mssql", ServiceName: "MSSQL", Enabled: true, AutoStart: true},
		{Name: "MySQL", BindIP: "127.0.0.1", Port: mysqlPort, Protocol: "mysql", ServiceName: "MySQL", Banner: "8.0.36", Enabled: true, AutoStart: true},
		{Name: "PostgreSQL", BindIP: "127.0.0.1", Port: pgPort, Protocol: "postgresql", ServiceName: "PostgreSQL", Enabled: true, AutoStart: true},
		{Name: "Oracle", BindIP: "127.0.0.1", Port: oraclePort, Protocol: "oracle", ServiceName: "Oracle", Enabled: true, AutoStart: true},
	}
	var httpID int64
	for _, sp := range specs {
		created, err := mgr.Create(sp)
		if err != nil {
			t.Fatalf("create %s: %v", sp.Name, err)
		}
		if created.Status != model.ListenerRunning {
			t.Fatalf("expected %s Running, got %s (%s)", sp.Name, created.Status, created.LastError)
		}
		if sp.Name == "HTTP" {
			httpID = created.ID
		}
	}

	// Probe HTTP (/.env scan path)
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/.env", httpPort))
	if err != nil {
		t.Fatalf("probe http: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// Probe HTTPS
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "portal.corp.local"}}
	httpsClient := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	resp2, err := httpsClient.Get(fmt.Sprintf("https://127.0.0.1:%d/login", httpsPort))
	if err != nil {
		t.Fatalf("probe https: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()

	// Probe Nacos
	resp3, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/nacos/v1/auth/users?pageNo=1&pageSize=10", nacosPort))
	if err != nil {
		t.Fatalf("probe nacos: %v", err)
	}
	_, _ = io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()

	// Probe SSH with password (must reject login and redact password!)
	_, _ = ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", sshPort), &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("SuperSecretSSHPass999")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})

	// Probe FTP with USER & PASS
	ftpConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ftpPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial ftp: %v", err)
	}
	_, _ = ftpConn.Write([]byte("USER ftpadmin\r\nPASS PlainFTPPassword777\r\nQUIT\r\n"))
	_, _ = io.ReadAll(ftpConn)
	_ = ftpConn.Close()

	// Probe Redis with AUTH & dangerous CONFIG SET
	redisConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", redisPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial redis: %v", err)
	}
	_, _ = redisConn.Write([]byte("AUTH PlainRedisSecret888\r\nCONFIG SET dir /var/spool/cron\r\nQUIT\r\n"))
	_, _ = io.ReadAll(redisConn)
	_ = redisConn.Close()

	// Probe SMB2, RDP, MSSQL
	smbConn, _ := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", smbPort), 2*time.Second)
	_, _ = smbConn.Write([]byte{0x00, 0x00, 0x00, 0x20, 0xfe, 'S', 'M', 'B', 0x40, 0x00})
	_ = smbConn.Close()

	rdpConn, _ := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rdpPort), 2*time.Second)
	_, _ = rdpConn.Write([]byte("\x03\x00\x00\x27\x22\xe0\x00\x00\x00\x00\x00Cookie: mstshash=administrator\r\n"))
	_ = rdpConn.Close()

	mssqlConn, _ := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mssqlPort), 2*time.Second)
	_, _ = mssqlConn.Write([]byte{0x12, 0x01, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0xff})
	_ = mssqlConn.Close()

	// Probe MySQL (read Greeting v10, send HandshakeResponse41 with user=dbadmin)
	mysqlConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mysqlPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial mysql: %v", err)
	}
	greetBuf := make([]byte, 256)
	gn, _ := mysqlConn.Read(greetBuf)
	if gn < 10 || greetBuf[4] != 0x0a {
		t.Fatalf("expected MySQL protocol v10 greeting, got %d bytes", gn)
	}
	var hs41 []byte
	hs41 = append(hs41, 0x8d, 0xa6, 0x08, 0x00) // CLIENT_PROTOCOL_41 | CLIENT_CONNECT_WITH_DB | CLIENT_PLUGIN_AUTH
	hs41 = append(hs41, 0x00, 0x00, 0x00, 0x01) // max_packet_size
	hs41 = append(hs41, 0x21)                   // charset
	hs41 = append(hs41, make([]byte, 23)...)    // 23 zero bytes
	hs41 = append(hs41, []byte("dbadmin\x00")...)
	hs41 = append(hs41, 0x04, 'x', 'x', 'x', 'x') // auth scramble
	hs41 = append(hs41, []byte("orders_db\x00mysql_native_password\x00")...)
	mysqlPkt := append([]byte{byte(len(hs41)), 0, 0, 0x01}, hs41...)
	_, _ = mysqlConn.Write(mysqlPkt)
	errReply, _ := io.ReadAll(mysqlConn)
	_ = mysqlConn.Close()
	if !strings.Contains(string(errReply), "Access denied for user 'dbadmin'") {
		t.Fatalf("expected MySQL ERR 1045 for dbadmin, got: %q", string(errReply))
	}

	// Probe PostgreSQL (SSLRequest -> 'N', StartupMessage v3.0 + PasswordMessage)
	pgConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", pgPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial postgres: %v", err)
	}
	_, _ = pgConn.Write([]byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f})
	sslAns := make([]byte, 1)
	_, _ = pgConn.Read(sslAns)
	if sslAns[0] != 'N' {
		t.Fatalf("expected PostgreSQL 'N' to SSLRequest, got %q", sslAns)
	}
	pgBody := []byte("user\x00postgres\x00database\x00prod\x00application_name\x00psql\x00\x00")
	pgLen := 8 + len(pgBody)
	pgStart := []byte{0, 0, 0, byte(pgLen), 0x00, 0x03, 0x00, 0x00}
	pgStart = append(pgStart, pgBody...)
	_, _ = pgConn.Write(pgStart)
	md5Buf := make([]byte, 32)
	_, _ = pgConn.Read(md5Buf)
	pwPayload := []byte("PlainPostgresPass555\x00")
	pwPkt := append([]byte{'p', 0, 0, 0, byte(4 + len(pwPayload))}, pwPayload...)
	_, _ = pgConn.Write(pwPkt)
	pgErrReply, _ := io.ReadAll(pgConn)
	_ = pgConn.Close()
	if !strings.Contains(string(pgErrReply), "28P01") {
		t.Fatalf("expected PostgreSQL 28P01 ErrorResponse, got: %q", string(pgErrReply))
	}

	// Probe Oracle TNS (CONNECT packet with SERVICE_NAME=ORCL)
	oraConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", oraclePort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial oracle: %v", err)
	}
	tnsDesc := "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=ORCL)(CID=(PROGRAM=sqlplus)(USER=scott))))"
	tnsLen := 8 + len(tnsDesc)
	oraPkt := append([]byte{byte(tnsLen >> 8), byte(tnsLen), 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}, []byte(tnsDesc)...)
	_, _ = oraConn.Write(oraPkt)
	oraReply, _ := io.ReadAll(oraConn)
	_ = oraConn.Close()
	if !strings.Contains(string(oraReply), "ERR=12514") {
		t.Fatalf("expected Oracle TNS ORA-12514 refuse packet, got: %q", string(oraReply))
	}

	// Wait briefly for all connection goroutines to emit events
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		cnt := len(events)
		mu.Unlock()
		if cnt >= 12 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	mu.Lock()
	gotCount := len(events)
	for _, ev := range events {
		if strings.Contains(ev.RawDataSummary, "SuperSecretSSHPass999") ||
			strings.Contains(ev.RawDataSummary, "PlainFTPPassword777") ||
			strings.Contains(ev.RawDataSummary, "PlainRedisSecret888") ||
			strings.Contains(ev.RawDataSummary, "PlainPostgresPass555") {
			mu.Unlock()
			t.Fatalf("CRITICAL: plaintext secret leaked in event: %+v", ev)
		}
	}
	mu.Unlock()

	if gotCount < 12 {
		t.Fatalf("expected >= 12 protocol events captured, got %d", gotCount)
	}

	// Test dynamic Stop & Restart
	if err := mgr.Stop(httpID); err != nil {
		t.Fatalf("stop http: %v", err)
	}
	stoppedHTTP, _ := mgr.Get(httpID)
	if stoppedHTTP.Status != model.ListenerStopped {
		t.Fatalf("expected Stopped, got %s", stoppedHTTP.Status)
	}
	if err := mgr.Restart(httpID); err != nil {
		t.Fatalf("restart http: %v", err)
	}
	restartedHTTP, _ := mgr.Get(httpID)
	if restartedHTTP.Status != model.ListenerRunning {
		t.Fatalf("expected Running after restart, got %s", restartedHTTP.Status)
	}
}
