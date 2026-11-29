package protocol

import (
	"bytes"
	"fmt"
	"time"

	"nettrap/internal/model"
)

func HandleSMB(cc *ConnContext) {
	_ = cc.Conn.SetReadDeadline(time.Now().Add(time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second))
	buf := make([]byte, 2048)
	n, _ := cc.Conn.Read(buf)

	if n == 0 {
		ev := NewBaseEvent(cc, model.EventTCPConnection, model.LevelInfo)
		ev.RequestSummary = "SMB 445 端口连接探测"
		cc.Emit(ev)
		return
	}

	payload := buf[:n]
	evType := model.EventSMBProbe
	level := model.LevelMedium
	tags := []string{"smb_probe"}
	dialect := ""

	switch {
	case bytes.Contains(payload, []byte{0xfe, 'S', 'M', 'B'}):
		dialect = "SMB2/SMB3"
		tags = append(tags, "smb2_negotiate")
		// Minimal NetBIOS + SMB2 STATUS_ACCESS_DENIED header without opening shares
		smb2Deny := make([]byte, 4+64)
		smb2Deny[3] = 64
		copy(smb2Deny[4:8], []byte{0xfe, 'S', 'M', 'B'})
		smb2Deny[4+2] = 64
		// Status: STATUS_ACCESS_DENIED (0xC0000022 LE)
		smb2Deny[4+8], smb2Deny[4+9], smb2Deny[4+10], smb2Deny[4+11] = 0x22, 0x00, 0x00, 0xc0
		_, _ = cc.Conn.Write(smb2Deny)
	case bytes.Contains(payload, []byte{0xff, 'S', 'M', 'B'}):
		dialect = "SMB1 (CIFS/EternalBlue Probe Candidate)"
		level = model.LevelHigh
		tags = append(tags, "smb1_probe")
	default:
		evType = model.EventProtocolAnomaly
		dialect = "Unknown/Malformed"
		tags = append(tags, "smb_anomaly")
	}

	ev := NewBaseEvent(cc, evType, level)
	ev.ClientBanner = dialect
	ev.Tags = tags
	ev.RequestSummary = fmt.Sprintf("SMB 协议探测 (%s, %d bytes)", dialect, n)
	ev.RawDataSummary = SafePayloadSummary(payload, cc.Honeypot.MaxSummaryBytes)
	cc.Emit(ev)
}

func HandleRDP(cc *ConnContext) {
	_ = cc.Conn.SetReadDeadline(time.Now().Add(time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second))
	buf := make([]byte, 2048)
	n, _ := cc.Conn.Read(buf)

	if n == 0 {
		ev := NewBaseEvent(cc, model.EventTCPConnection, model.LevelInfo)
		ev.RequestSummary = "RDP 3389 端口连接探测"
		cc.Emit(ev)
		return
	}

	payload := buf[:n]
	evType := model.EventRDPProbe
	level := model.LevelMedium
	tags := []string{"rdp_probe"}
	protoVer := "Unknown"
	cookieHint := ""

	// TPKT version 3 (0x03 0x00) + X.224 Connection Request (0xe0)
	if n >= 7 && payload[0] == 0x03 && payload[1] == 0x00 && (payload[5]&0xf0) == 0xe0 {
		protoVer = "TPKT v3 / X.224 RDP Negotiation"
		if idx := bytes.Index(payload, []byte("Cookie: mstshash=")); idx >= 0 {
			rest := payload[idx+len("Cookie: mstshash="):]
			if end := bytes.IndexAny(rest, "\r\n"); end >= 0 {
				rest = rest[:end]
			}
			cookieHint = SafePayloadSummary(rest, 64)
		}
		// Reply with X.224 Connection Confirm + RDP_NEG_FAILURE (HYBRID_REQUIRED_BY_SERVER)
		rdpReject := []byte{
			0x03, 0x00, 0x00, 0x13, // TPKT Header (len=19)
			0x0e,                   // X.224 Length
			0xd0,                   // X.224 Connection Confirm
			0x00, 0x00, 0x12, 0x34, 0x00,
			0x03, 0x00, 0x08, 0x00, // RDP_NEG_FAILURE
			0x05, 0x00, 0x00, 0x00, // SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER
		}
		_, _ = cc.Conn.Write(rdpReject)
	} else {
		evType = model.EventProtocolAnomaly
		tags = append(tags, "rdp_anomaly")
	}

	ev := NewBaseEvent(cc, evType, level)
	ev.ClientBanner = protoVer
	if cookieHint != "" {
		ev.AuthUsername = cookieHint
	}
	ev.Tags = tags
	if cookieHint != "" {
		ev.RequestSummary = fmt.Sprintf("RDP 握手探测 (%s, mstshash=%s)", protoVer, cookieHint)
	} else {
		ev.RequestSummary = fmt.Sprintf("RDP 服务探测 (%s, %d bytes)", protoVer, n)
	}
	ev.RawDataSummary = SafePayloadSummary(payload, cc.Honeypot.MaxSummaryBytes)
	cc.Emit(ev)
}

func HandleMSSQL(cc *ConnContext) {
	_ = cc.Conn.SetReadDeadline(time.Now().Add(time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second))
	buf := make([]byte, 2048)
	n, _ := cc.Conn.Read(buf)

	if n == 0 {
		ev := NewBaseEvent(cc, model.EventTCPConnection, model.LevelInfo)
		ev.RequestSummary = "MSSQL 1433 端口连接探测"
		cc.Emit(ev)
		return
	}

	payload := buf[:n]
	evType := model.EventMSSQLProbe
	level := model.LevelMedium
	tags := []string{"mssql_probe"}
	pktType := ""

	// TDS packet header: byte 0 = 0x12 (Pre-Login), 0x10 (TDS7 Login), 0x01 (SQL Batch)
	switch payload[0] {
	case 0x12:
		pktType = "TDS Pre-Login (0x12)"
		// Minimal TDS Tabular Result (0x04) Pre-Login response (SQL Server 15.0.2000)
		tdsPreloginResp := []byte{
			0x04, 0x01, 0x00, 0x25, 0x00, 0x00, 0x01, 0x00,
			0x00, 0x00, 0x15, 0x00, 0x06,
			0x01, 0x00, 0x1b, 0x00, 0x01,
			0x02, 0x00, 0x1c, 0x00, 0x01,
			0xff,
			0x0f, 0x00, 0x07, 0xd0, 0x00, 0x00, // Version 15.0.2000
			0x02, // ENCRYPT_NOT_SUP
			0x00,
		}
		_, _ = cc.Conn.Write(tdsPreloginResp)
	case 0x10:
		pktType = "TDS7 Login Attempt (0x10)"
		level = model.LevelHigh
		tags = append(tags, "mssql_login_attempt")
	case 0x01:
		pktType = "TDS SQL Batch Probe (0x01)"
		level = model.LevelHigh
	default:
		evType = model.EventProtocolAnomaly
		pktType = fmt.Sprintf("Non-TDS Packet (0x%02x)", payload[0])
		tags = append(tags, "mssql_anomaly")
	}

	ev := NewBaseEvent(cc, evType, level)
	ev.CommandType = pktType
	ev.Tags = tags
	ev.RequestSummary = fmt.Sprintf("MSSQL 服务探测 (%s, %d bytes)", pktType, n)
	ev.RawDataSummary = SafePayloadSummary(payload, cc.Honeypot.MaxSummaryBytes)
	cc.Emit(ev)
}
