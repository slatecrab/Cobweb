package protocol

import (
	"bufio"
	"fmt"
	"strings"
	"time"

	"nettrap/internal/crypto"
	"nettrap/internal/model"
)

func HandleFTP(cc *ConnContext) {
	deadline := time.Now().Add(time.Duration(cc.Honeypot.MaxSessionSeconds) * time.Second)
	_ = cc.Conn.SetDeadline(deadline)

	banner := strings.TrimSpace(cc.Listener.Banner)
	if banner == "" {
		banner = "220 ProFTPD 1.3.8 Server (Internal FTP)"
	}
	if !strings.HasPrefix(banner, "220") {
		banner = "220 " + banner
	}
	_, _ = cc.Conn.Write([]byte(banner + "\r\n"))

	scanner := bufio.NewScanner(cc.Conn)
	scanner.Buffer(make([]byte, 1024), 4096)

	var commands []string
	var transcript []string
	var lastUser string
	var users []string
	authAttempts := 0
	anomaly := false

	for step := 0; step < 16 && scanner.Scan(); step++ {
		_ = cc.Conn.SetReadDeadline(time.Now().Add(time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second))
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		cmd := strings.ToUpper(parts[0])
		arg := ""
		if len(parts) > 1 {
			arg = parts[1]
		}
		commands = append(commands, cmd)

		switch cmd {
		case "USER":
			lastUser = SafePayloadSummary([]byte(arg), 64)
			users = append(users, lastUser)
			transcript = append(transcript, "USER "+lastUser)
			_, _ = cc.Conn.Write([]byte("331 Password required for " + lastUser + "\r\n"))
		case "PASS":
			authAttempts++
			// Never store plaintext password
			transcript = append(transcript, "PASS "+crypto.RedactSecretSummary(arg))
			_, _ = cc.Conn.Write([]byte("530 Login incorrect.\r\n"))
		case "SYST":
			transcript = append(transcript, "SYST")
			_, _ = cc.Conn.Write([]byte("215 UNIX Type: L8\r\n"))
		case "FEAT":
			transcript = append(transcript, "FEAT")
			_, _ = cc.Conn.Write([]byte("211-Features:\r\n UTF8\r\n PASV\r\n211 End\r\n"))
		case "AUTH":
			transcript = append(transcript, "AUTH "+SafePayloadSummary([]byte(arg), 32))
			_, _ = cc.Conn.Write([]byte("504 Security mechanism not implemented.\r\n"))
		case "QUIT":
			transcript = append(transcript, "QUIT")
			_, _ = cc.Conn.Write([]byte("221 Goodbye.\r\n"))
			goto done
		case "PWD", "LIST", "RETR", "STOR", "PASV", "EPSV", "PORT", "CWD", "TYPE":
			transcript = append(transcript, cmd+" "+SafePayloadSummary([]byte(arg), 64))
			_, _ = cc.Conn.Write([]byte("530 Please login with USER and PASS.\r\n"))
		default:
			if len(cmd) > 16 || strings.HasPrefix(cmd, "GET") || strings.HasPrefix(cmd, "POST") {
				anomaly = true
			}
			transcript = append(transcript, SafePayloadSummary([]byte(line), 120))
			_, _ = cc.Conn.Write([]byte("500 Unknown command.\r\n"))
		}
	}

done:
	evType := model.EventFTPProbe
	level := model.LevelLow
	var tags []string
	tags = append(tags, "ftp_probe")
	if anomaly {
		evType = model.EventProtocolAnomaly
		level = model.LevelMedium
		tags = append(tags, "ftp_anomaly")
	} else if authAttempts > 0 {
		level = model.LevelMedium
		tags = append(tags, "ftp_auth_attempt")
	} else if len(commands) == 0 {
		evType = model.EventTCPConnection
		level = model.LevelInfo
	}

	ev := NewBaseEvent(cc, evType, level)
	ev.CommandType = strings.Join(uniqueStrings(commands), ",")
	ev.AuthUsername = strings.Join(uniqueStrings(users), ",")
	ev.AuthAttempts = authAttempts
	ev.Tags = tags
	if authAttempts > 0 {
		ev.RequestSummary = fmt.Sprintf("FTP 认证探测 (%d 次尝试, 用户名=%s)", authAttempts, ev.AuthUsername)
	} else if len(commands) > 0 {
		ev.RequestSummary = fmt.Sprintf("FTP 命令探测 (%s)", ev.CommandType)
	} else {
		ev.RequestSummary = "FTP Banner 连接探测"
	}
	ev.RawDataSummary = strings.Join(transcript, " | ")
	cc.Emit(ev)
}
