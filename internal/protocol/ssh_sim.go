package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"nettrap/internal/crypto"
	"nettrap/internal/model"
)

var (
	sshSignerOnce sync.Once
	sshHostSigner ssh.Signer
)

func getEphemeralSSHHostKey() ssh.Signer {
	sshSignerOnce.Do(func() {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err == nil {
			signer, sErr := ssh.NewSignerFromKey(priv)
			if sErr == nil {
				sshHostSigner = signer
			}
		}
	})
	return sshHostSigner
}

type peekCaptureConn struct {
	net.Conn
	mu       sync.Mutex
	captured bytes.Buffer
}

func (p *peekCaptureConn) Read(b []byte) (int, error) {
	n, err := p.Conn.Read(b)
	if n > 0 {
		p.mu.Lock()
		if p.captured.Len() < 512 {
			remain := 512 - p.captured.Len()
			if n < remain {
				remain = n
			}
			p.captured.Write(b[:remain])
		}
		p.mu.Unlock()
	}
	return n, err
}

func (p *peekCaptureConn) FirstLine() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	data := p.captured.Bytes()
	if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
		data = data[:idx]
	}
	return strings.TrimSpace(SafePayloadSummary(data, 160))
}

func HandleSSH(cc *ConnContext) {
	_ = cc.Conn.SetDeadline(time.Now().Add(time.Duration(cc.Honeypot.MaxSessionSeconds) * time.Second))
	wrapped := &peekCaptureConn{Conn: cc.Conn}

	signer := getEphemeralSSHHostKey()
	if signer == nil {
		HandleGenericTCP(cc)
		return
	}

	banner := strings.TrimSpace(cc.Listener.Banner)
	if !strings.HasPrefix(banner, "SSH-2.0-") {
		banner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
	}

	var mu sync.Mutex
	var usernames []string
	var redactedCreds []string
	authAttempts := 0
	var clientVer string

	sshCfg := &ssh.ServerConfig{
		ServerVersion: banner,
		MaxAuthTries:  6,
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			mu.Lock()
			authAttempts++
			clientVer = string(c.ClientVersion())
			user := SafePayloadSummary([]byte(c.User()), 64)
			usernames = append(usernames, user)
			// Strictly redact plaintext password
			redactedCreds = append(redactedCreds, fmt.Sprintf("user=%s pass=%s", user, crypto.RedactSecretSummary(string(pass))))
			mu.Unlock()
			return nil, errors.New("permission denied")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			mu.Lock()
			authAttempts++
			clientVer = string(c.ClientVersion())
			user := SafePayloadSummary([]byte(c.User()), 64)
			usernames = append(usernames, user)
			redactedCreds = append(redactedCreds, fmt.Sprintf("user=%s pubkey_type=%s", user, key.Type()))
			mu.Unlock()
			return nil, errors.New("publickey rejected")
		},
	}
	sshCfg.AddHostKey(signer)

	sshConn, _, _, handshakeErr := ssh.NewServerConn(wrapped, sshCfg)
	if sshConn != nil {
		_ = sshConn.Close()
	}

	firstLine := wrapped.FirstLine()
	if clientVer == "" && strings.HasPrefix(firstLine, "SSH-") {
		clientVer = firstLine
	}

	evType := model.EventSSHProbe
	level := model.LevelLow
	var tags []string
	tags = append(tags, "ssh_probe")

	isAnomaly := false
	if firstLine != "" && !strings.HasPrefix(firstLine, "SSH-") {
		evType = model.EventProtocolAnomaly
		level = model.LevelMedium
		isAnomaly = true
		tags = append(tags, "ssh_protocol_anomaly")
	} else if authAttempts > 0 {
		level = model.LevelMedium
		if authAttempts >= 3 {
			level = model.LevelHigh
		}
		tags = append(tags, "ssh_auth_attempt")
	}

	ev := NewBaseEvent(cc, evType, level)
	ev.ClientBanner = clientVer
	ev.AuthAttempts = authAttempts
	if len(usernames) > 0 {
		ev.AuthUsername = strings.Join(uniqueStrings(usernames), ",")
	}
	ev.Tags = tags
	ev.Extra["server_banner"] = banner
	if handshakeErr != nil {
		ev.Extra["handshake_result"] = handshakeErr.Error()
	}

	switch {
	case isAnomaly:
		ev.RequestSummary = "SSH 端口收到非 SSH 协议异常载荷"
		ev.RawDataSummary = firstLine
	case authAttempts > 0:
		ev.RequestSummary = fmt.Sprintf("SSH 认证尝试 %d 次 (客户端=%s, 用户名=%s)", authAttempts, truncateStr(clientVer, 48), ev.AuthUsername)
		ev.RawDataSummary = strings.Join(redactedCreds, "; ")
	case clientVer != "":
		ev.RequestSummary = fmt.Sprintf("SSH 版本握手探测 (客户端=%s)", truncateStr(clientVer, 64))
		ev.RawDataSummary = clientVer
	default:
		ev.EventType = model.EventTCPConnection
		ev.EventLevel = model.LevelInfo
		ev.RequestSummary = "SSH 端口连接探测 (未发送 Banner)"
	}
	cc.Emit(ev)
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}
