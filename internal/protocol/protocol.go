package protocol

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"nettrap/internal/config"
	"nettrap/internal/model"
)

type EventSink func(ev *model.Event)

type ConnContext struct {
	Conn       net.Conn
	Listener   model.Listener
	Honeypot   config.HoneypotConfig
	TLSConfig  *tls.Config
	CustomHTML []byte
	StartedAt  time.Time
	SessionID  string
	SourceIP   string
	SourcePort int
	DestIP     string
	DestPort   int
	Emit       EventSink
}

func NewBaseEvent(cc *ConnContext, eventType, level string) *model.Event {
	return &model.Event{
		EventID:         uuid.NewString(),
		EventType:       eventType,
		EventLevel:      level,
		SourceIP:        cc.SourceIP,
		SourcePort:      cc.SourcePort,
		DestinationIP:   cc.DestIP,
		DestinationPort: cc.DestPort,
		Protocol:        strings.ToUpper(cc.Listener.Protocol),
		ServiceName:     cc.Listener.ServiceName,
		ListenerID:      cc.Listener.ID,
		Timestamp:       time.Now().UTC(),
		DurationMs:      time.Since(cc.StartedAt).Milliseconds(),
		SessionID:       cc.SessionID,
		Headers:         map[string]string{},
		TLSInfo:         map[string]any{},
		Extra:           map[string]any{},
		Tags:            []string{},
		EventStatus:     "recorded",
	}
}

func SafePayloadSummary(data []byte, maxBytes int) string {
	if len(data) == 0 {
		return ""
	}
	if maxBytes > 0 && len(data) > maxBytes {
		data = data[:maxBytes]
	}
	if utf8.Valid(data) {
		var b strings.Builder
		for _, r := range string(data) {
			if r == '\r' || r == '\n' || r == '\t' || (r >= 32 && r < 127) || r >= 128 {
				b.WriteRune(r)
			} else {
				fmt.Fprintf(&b, "\\x%02x", r)
			}
		}
		return strings.TrimSpace(b.String())
	}
	hexLen := len(data)
	if hexLen > 256 {
		hexLen = 256
	}
	return "HEX:" + hex.EncodeToString(data[:hexLen])
}

func Dispatch(cc *ConnContext) {
	switch strings.ToLower(strings.TrimSpace(cc.Listener.Protocol)) {
	case "http":
		HandleHTTP(cc, false, false)
	case "https":
		HandleHTTP(cc, true, false)
	case "nacos":
		HandleHTTP(cc, false, true)
	case "ssh":
		HandleSSH(cc)
	case "ftp":
		HandleFTP(cc)
	case "redis":
		HandleRedis(cc)
	case "smb":
		HandleSMB(cc)
	case "rdp":
		HandleRDP(cc)
	case "mssql":
		HandleMSSQL(cc)
	case "mysql":
		HandleMySQL(cc)
	case "postgresql", "postgres":
		HandlePostgres(cc)
	case "oracle":
		HandleOracle(cc)
	default:
		HandleGenericTCP(cc)
	}
}

func HandleGenericTCP(cc *ConnContext) {
	_ = cc.Conn.SetReadDeadline(time.Now().Add(time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second))
	if cc.Listener.Banner != "" {
		_ = cc.Conn.SetWriteDeadline(time.Now().Add(time.Duration(cc.Honeypot.WriteTimeoutSeconds) * time.Second))
		_, _ = cc.Conn.Write([]byte(cc.Listener.Banner + "\r\n"))
	}
	buf := make([]byte, 2048)
	n, _ := cc.Conn.Read(buf)
	evType := model.EventTCPConnection
	level := model.LevelInfo
	if n > 0 {
		evType = model.EventServiceProbe
		level = model.LevelLow
	}
	ev := NewBaseEvent(cc, evType, level)
	ev.RawDataSummary = SafePayloadSummary(buf[:n], cc.Honeypot.MaxSummaryBytes)
	if n > 0 {
		ev.RequestSummary = fmt.Sprintf("TCP 服务探测 (%d bytes)", n)
	} else {
		ev.RequestSummary = "TCP 端口连接探测"
	}
	cc.Emit(ev)
}
