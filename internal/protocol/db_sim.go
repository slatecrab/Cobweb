package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"time"

	"nettrap/internal/crypto"
	"nettrap/internal/model"
)

// HandleMySQL emulates a low-interaction MySQL 8.0 / 5.7 wire-protocol server (TCP 3306):
// 1. Sends a spec-compliant Protocol v10 Handshake packet (without SSL capability so clients send HandshakeResponse41 directly).
// 2. Extracts attempted username, target database, and client auth plugin from HandshakeResponse41.
// 3. Redacts authentication scramble/secrets and replies with standard MySQL ERR 1045 (#28000 Access denied).
func HandleMySQL(cc *ConnContext) {
	readTimeout := time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second
	if readTimeout <= 0 {
		readTimeout = 10 * time.Second
	}
	writeTimeout := time.Duration(cc.Honeypot.WriteTimeoutSeconds) * time.Second
	if writeTimeout <= 0 {
		writeTimeout = 10 * time.Second
	}

	ver := sanitizeHeaderToken(cc.Listener.Banner, "8.0.36-0ubuntu0.22.04.1")
	if strings.HasPrefix(strings.ToLower(ver), "mysql ") {
		ver = strings.TrimSpace(ver[6:])
	}
	if ver == "" {
		ver = "8.0.36"
	}

	greeting := buildMySQLGreetingPacket(ver)
	_ = cc.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := cc.Conn.Write(greeting); err != nil {
		return
	}

	_ = cc.Conn.SetReadDeadline(time.Now().Add(readTimeout))
	buf := make([]byte, 2048)
	n, _ := cc.Conn.Read(buf)
	if n == 0 {
		ev := NewBaseEvent(cc, model.EventTCPConnection, model.LevelInfo)
		ev.RequestSummary = fmt.Sprintf("MySQL %d banner grab / port scan", cc.DestPort)
		cc.Emit(ev)
		return
	}

	payload := buf[:n]
	evType := model.EventMySQLProbe
	level := model.LevelMedium
	tags := []string{"mysql_probe"}
	var username, dbName, pluginName string
	authAttempts := 0

	if n >= 4 && payload[3] == 0x01 && n >= 36 {
		body := payload[4:]
		clientCaps := binary.LittleEndian.Uint32(body[0:4])
		if clientCaps&0x00000200 != 0 && len(body) > 32 { // CLIENT_PROTOCOL_41
			rest := body[32:]
			if nulIdx := bytes.IndexByte(rest, 0); nulIdx >= 0 {
				username = sanitizeCredentialField(string(rest[:nulIdx]))
				pos := nulIdx + 1
				// Skip auth_response (1-byte length or length-encoded)
				if pos < len(rest) {
					authLen := int(rest[pos])
					pos += 1 + authLen
				}
				// Optional database name if CLIENT_CONNECT_WITH_DB (0x00000008)
				if clientCaps&0x00000008 != 0 && pos < len(rest) {
					if dbEnd := bytes.IndexByte(rest[pos:], 0); dbEnd >= 0 {
						dbName = sanitizeCredentialField(string(rest[pos : pos+dbEnd]))
						pos += dbEnd + 1
					}
				}
				// Optional client_plugin_name if CLIENT_PLUGIN_AUTH (0x00080000)
				if clientCaps&0x00080000 != 0 && pos < len(rest) {
					if plEnd := bytes.IndexByte(rest[pos:], 0); plEnd >= 0 {
						pluginName = sanitizeCredentialField(string(rest[pos : pos+plEnd]))
					}
				}
			}
			authAttempts = 1
			level = model.LevelMedium
			tags = append(tags, "mysql_auth_attempt")
			errUser := username
			if errUser == "" {
				errUser = "root"
			}
			errPkt := buildMySQLErrorPacket(2, 1045, "28000",
				fmt.Sprintf("Access denied for user '%s'@'%s' (using password: YES)", errUser, cc.SourceIP))
			_ = cc.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_, _ = cc.Conn.Write(errPkt)
		} else {
			evType = model.EventProtocolAnomaly
			tags = append(tags, "mysql_legacy_or_anomaly")
		}
	} else {
		evType = model.EventProtocolAnomaly
		tags = append(tags, "mysql_anomaly")
	}

	ev := NewBaseEvent(cc, evType, level)
	ev.AuthUsername = username
	ev.AuthAttempts = authAttempts
	ev.ClientBanner = pluginName
	ev.CommandType = "HandshakeResponse41"
	ev.Tags = tags
	if authAttempts > 0 {
		ev.RequestSummary = fmt.Sprintf("MySQL login attempt (user=%s, db=%s, plugin=%s)", nonEmpty(username, "<empty>"), nonEmpty(dbName, "-"), nonEmpty(pluginName, "mysql_native_password"))
		ev.RawDataSummary = fmt.Sprintf("MySQL HandshakeResponse41 user=%s db=%s plugin=%s auth=[REDACTED]", nonEmpty(username, "<empty>"), nonEmpty(dbName, "-"), nonEmpty(pluginName, "-"))
	} else {
		ev.RequestSummary = fmt.Sprintf("MySQL protocol probe (%d bytes)", n)
		ev.RawDataSummary = crypto.RedactText(SafePayloadSummary(payload, cc.Honeypot.MaxSummaryBytes), cc.Honeypot.MaxSummaryBytes)
	}
	cc.Emit(ev)
}

func buildMySQLGreetingPacket(serverVer string) []byte {
	var b bytes.Buffer
	b.WriteByte(0x0a) // protocol_version = 10
	b.WriteString(serverVer)
	b.WriteByte(0x00)
	_ = binary.Write(&b, binary.LittleEndian, uint32(1042)) // connection_id
	b.WriteString("4a6f2b91")                               // auth_plugin_data_part_1 (8 bytes)
	b.WriteByte(0x00)                                       // filler
	// capability_flags_1: 0xf7f7 (CLIENT_SSL 0x0800 intentionally cleared)
	b.Write([]byte{0xf7, 0xf7})
	b.WriteByte(0x21)           // character_set: utf8_general_ci
	b.Write([]byte{0x02, 0x00}) // status_flags: SERVER_STATUS_AUTOCOMMIT
	// capability_flags_2: CLIENT_PLUGIN_AUTH (0x00080000 >> 16 = 0x0008 LE)
	b.Write([]byte{0x08, 0x00})
	b.WriteByte(21)                  // auth_plugin_data_len
	b.Write(make([]byte, 10))        // 10 reserved zero bytes
	b.WriteString("7c3d8e1a5f20\x00") // auth_plugin_data_part_2 (13 bytes incl. NUL)
	b.WriteString("mysql_native_password\x00")

	body := b.Bytes()
	pkt := make([]byte, 4+len(body))
	pkt[0] = byte(len(body))
	pkt[1] = byte(len(body) >> 8)
	pkt[2] = byte(len(body) >> 16)
	pkt[3] = 0x00 // sequence_id = 0
	copy(pkt[4:], body)
	return pkt
}

func buildMySQLErrorPacket(seqID byte, errCode uint16, sqlState string, msg string) []byte {
	if len(sqlState) != 5 {
		sqlState = "28000"
	}
	var b bytes.Buffer
	b.WriteByte(0xff) // ERR_Packet header
	_ = binary.Write(&b, binary.LittleEndian, errCode)
	b.WriteByte('#')
	b.WriteString(sqlState)
	b.WriteString(msg)

	body := b.Bytes()
	pkt := make([]byte, 4+len(body))
	pkt[0] = byte(len(body))
	pkt[1] = byte(len(body) >> 8)
	pkt[2] = byte(len(body) >> 16)
	pkt[3] = seqID
	copy(pkt[4:], body)
	return pkt
}

// HandlePostgres emulates a low-interaction PostgreSQL v3.0 wire-protocol server (TCP 5432):
// 1. Handles optional SSLRequest (80877103) by replying 'N' so psql/JDBC/DBeaver proceed with StartupMessage.
// 2. Parses StartupMessage (v3.0 = 196608) for user, database, and application_name.
// 3. Issues an MD5 challenge ('R'), captures optional PasswordMessage ('p') with full secret redaction,
//    and returns authentic SQLSTATE 28P01 ErrorResponse ('E').
func HandlePostgres(cc *ConnContext) {
	readTimeout := time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second
	if readTimeout <= 0 {
		readTimeout = 10 * time.Second
	}
	writeTimeout := time.Duration(cc.Honeypot.WriteTimeoutSeconds) * time.Second
	if writeTimeout <= 0 {
		writeTimeout = 10 * time.Second
	}

	_ = cc.Conn.SetReadDeadline(time.Now().Add(readTimeout))
	buf := make([]byte, 2048)
	n, _ := cc.Conn.Read(buf)
	if n == 0 {
		ev := NewBaseEvent(cc, model.EventTCPConnection, model.LevelInfo)
		ev.RequestSummary = fmt.Sprintf("PostgreSQL %d port connection probe", cc.DestPort)
		cc.Emit(ev)
		return
	}

	payload := buf[:n]
	sslRequested := false

	// PostgreSQL SSLRequest: length=8, code=80877103 (0x04d2162f)
	if n >= 8 && binary.BigEndian.Uint32(payload[0:4]) == 8 && binary.BigEndian.Uint32(payload[4:8]) == 80877103 {
		sslRequested = true
		_ = cc.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_, _ = cc.Conn.Write([]byte{'N'})

		_ = cc.Conn.SetReadDeadline(time.Now().Add(readTimeout))
		n2, _ := cc.Conn.Read(buf)
		if n2 == 0 {
			ev := NewBaseEvent(cc, model.EventPostgresProbe, model.LevelLow)
			ev.Tags = []string{"postgres_probe", "postgres_ssl_probe"}
			ev.RequestSummary = "PostgreSQL SSL negotiation probe"
			ev.RawDataSummary = "SSLRequest (80877103) -> N"
			cc.Emit(ev)
			return
		}
		payload = buf[:n2]
		n = n2
	}

	evType := model.EventPostgresProbe
	level := model.LevelMedium
	tags := []string{"postgres_probe"}
	if sslRequested {
		tags = append(tags, "postgres_ssl_probe")
	}

	var username, dbName, appName string
	authAttempts := 0

	if n >= 8 {
		protoCode := binary.BigEndian.Uint32(payload[4:8])
		switch protoCode {
		case 196608: // Protocol v3.0 (0x00030000) StartupMessage
			kv := parsePostgresStartupKV(payload[8:])
			username = sanitizeCredentialField(kv["user"])
			dbName = sanitizeCredentialField(kv["database"])
			appName = sanitizeCredentialField(kv["application_name"])

			// Send AuthenticationMD5Password ('R', len=12, type=5, salt=4 bytes)
			md5Req := []byte{'R', 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x05, 0x41, 0x7b, 0x2c, 0x9e}
			_ = cc.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_, _ = cc.Conn.Write(md5Req)

			// Wait briefly for PasswordMessage ('p')
			pwWait := 3 * time.Second
			if readTimeout < pwWait {
				pwWait = readTimeout
			}
			_ = cc.Conn.SetReadDeadline(time.Now().Add(pwWait))
			pbuf := make([]byte, 1024)
			pn, _ := cc.Conn.Read(pbuf)
			if pn > 0 && pbuf[0] == 'p' {
				authAttempts = 1
				tags = append(tags, "postgres_auth_attempt")
			} else if username != "" {
				authAttempts = 1
				tags = append(tags, "postgres_startup_user")
			}

			errUser := nonEmpty(username, "postgres")
			errPkt := buildPostgresErrorPacket("28P01", fmt.Sprintf("password authentication failed for user %q", errUser))
			_ = cc.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_, _ = cc.Conn.Write(errPkt)

		case 80877102: // CancelRequest
			tags = append(tags, "postgres_cancel_probe")
		default:
			evType = model.EventProtocolAnomaly
			tags = append(tags, "postgres_anomaly")
		}
	} else {
		evType = model.EventProtocolAnomaly
		tags = append(tags, "postgres_anomaly")
	}

	ev := NewBaseEvent(cc, evType, level)
	ev.AuthUsername = username
	ev.AuthAttempts = authAttempts
	ev.ClientBanner = appName
	ev.CommandType = "StartupMessage"
	ev.Tags = tags
	if username != "" || authAttempts > 0 {
		ev.RequestSummary = fmt.Sprintf("PostgreSQL login probe (user=%s, db=%s, app=%s)", nonEmpty(username, "<empty>"), nonEmpty(dbName, "-"), nonEmpty(appName, "-"))
		ev.RawDataSummary = fmt.Sprintf("PostgreSQL v3.0 user=%s database=%s application_name=%s password=[REDACTED]", nonEmpty(username, "<empty>"), nonEmpty(dbName, "-"), nonEmpty(appName, "-"))
	} else {
		ev.RequestSummary = fmt.Sprintf("PostgreSQL protocol probe (%d bytes)", n)
		ev.RawDataSummary = crypto.RedactText(SafePayloadSummary(payload, cc.Honeypot.MaxSummaryBytes), cc.Honeypot.MaxSummaryBytes)
	}
	cc.Emit(ev)
}

func parsePostgresStartupKV(raw []byte) map[string]string {
	out := make(map[string]string)
	parts := bytes.Split(raw, []byte{0})
	for i := 0; i+1 < len(parts); i += 2 {
		k := strings.TrimSpace(string(parts[i]))
		if k == "" {
			break
		}
		v := string(parts[i+1])
		if len(out) < 16 {
			out[strings.ToLower(k)] = v
		}
	}
	return out
}

func buildPostgresErrorPacket(code, message string) []byte {
	var fields bytes.Buffer
	fields.WriteByte('S')
	fields.WriteString("FATAL\x00")
	fields.WriteByte('V')
	fields.WriteString("FATAL\x00")
	fields.WriteByte('C')
	fields.WriteString(code)
	fields.WriteByte(0)
	fields.WriteByte('M')
	fields.WriteString(message)
	fields.WriteByte(0)
	fields.WriteByte(0) // terminator

	fb := fields.Bytes()
	pkt := make([]byte, 1+4+len(fb))
	pkt[0] = 'E'
	binary.BigEndian.PutUint32(pkt[1:5], uint32(4+len(fb)))
	copy(pkt[5:], fb)
	return pkt
}

var tnsKVRe = regexp.MustCompile(`(?i)\(\s*(SERVICE_NAME|SID|USER|PROGRAM|HOST|COMMAND)\s*=\s*([^()]+)\)`)

// HandleOracle emulates a low-interaction Oracle Net8 / TNS Listener (TCP 1521):
// 1. Parses TNS CONNECT (0x01) packets and extracts SERVICE_NAME, SID, USER, PROGRAM, and COMMAND fields.
// 2. Flags unauthenticated TNS command / SID brute-force / SERVICE_REGISTER poisoning probes.
// 3. Replies with an authentic Oracle 19c TNS REFUSE (0x04) ORA-12514 packet.
func HandleOracle(cc *ConnContext) {
	readTimeout := time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second
	if readTimeout <= 0 {
		readTimeout = 10 * time.Second
	}
	writeTimeout := time.Duration(cc.Honeypot.WriteTimeoutSeconds) * time.Second
	if writeTimeout <= 0 {
		writeTimeout = 10 * time.Second
	}

	_ = cc.Conn.SetReadDeadline(time.Now().Add(readTimeout))
	buf := make([]byte, 2048)
	n, _ := cc.Conn.Read(buf)
	if n == 0 {
		ev := NewBaseEvent(cc, model.EventTCPConnection, model.LevelInfo)
		ev.RequestSummary = fmt.Sprintf("Oracle TNS %d port connection probe", cc.DestPort)
		cc.Emit(ev)
		return
	}

	payload := buf[:n]
	evType := model.EventOracleProbe
	level := model.LevelMedium
	tags := []string{"oracle_probe"}

	var sid, svcName, user, program, tnsCmd string
	authAttempts := 0
	upperRaw := strings.ToUpper(string(payload))

	isTNS := (n >= 8 && (payload[4] == 0x01 || payload[4] == 0x06 || payload[4] == 0x0b)) ||
		strings.Contains(upperRaw, "(DESCRIPTION") || strings.Contains(upperRaw, "(CONNECT_DATA")

	if isTNS {
		matches := tnsKVRe.FindAllStringSubmatch(string(payload), 16)
		for _, m := range matches {
			if len(m) < 3 {
				continue
			}
			val := sanitizeCredentialField(m[2])
			switch strings.ToUpper(m[1]) {
			case "SID":
				sid = val
			case "SERVICE_NAME":
				svcName = val
			case "USER":
				user = val
			case "PROGRAM":
				program = val
			case "COMMAND":
				tnsCmd = strings.ToLower(val)
			}
		}

		if strings.Contains(upperRaw, "SERVICE_REGISTER") {
			level = model.LevelCritical
			tags = append(tags, "oracle_tns_poison_attempt")
		} else if tnsCmd != "" {
			tags = append(tags, "oracle_tns_cmd")
			if tnsCmd != "ping" {
				level = model.LevelHigh
			}
		}

		if sid != "" || svcName != "" || user != "" {
			authAttempts = 1
			tags = append(tags, "oracle_sid_probe")
		}

		refusePkt := buildOracleTNSRefusePacket()
		_ = cc.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_, _ = cc.Conn.Write(refusePkt)
	} else {
		evType = model.EventProtocolAnomaly
		tags = append(tags, "oracle_anomaly")
	}

	targetDB := nonEmpty(svcName, sid)
	ev := NewBaseEvent(cc, evType, level)
	if user != "" {
		ev.AuthUsername = user
	} else if targetDB != "" {
		ev.AuthUsername = "SID:" + targetDB
	}
	ev.AuthAttempts = authAttempts
	ev.ClientBanner = program
	ev.CommandType = nonEmpty(tnsCmd, "TNS_CONNECT")
	ev.Tags = tags
	if isTNS {
		ev.RequestSummary = fmt.Sprintf("Oracle TNS probe (service/sid=%s, user=%s, cmd=%s, prog=%s)",
			nonEmpty(targetDB, "-"), nonEmpty(user, "-"), nonEmpty(tnsCmd, "connect"), nonEmpty(program, "-"))
	} else {
		ev.RequestSummary = fmt.Sprintf("Oracle port non-TNS probe (%d bytes)", n)
	}
	ev.RawDataSummary = crypto.RedactText(SafePayloadSummary(payload, cc.Honeypot.MaxSummaryBytes), cc.Honeypot.MaxSummaryBytes)
	cc.Emit(ev)
}

func buildOracleTNSRefusePacket() []byte {
	// VSNNUM=318767104 (Oracle 19c 19.0.0.0.0), ERR=12514 (TNS:listener does not currently know of service requested)
	const refuseDesc = "(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))"
	dataLen := len(refuseDesc)
	totalLen := 12 + dataLen
	pkt := make([]byte, totalLen)
	binary.BigEndian.PutUint16(pkt[0:2], uint16(totalLen))
	pkt[4] = 0x04 // TNS Packet Type: REFUSE
	pkt[8] = 0x22 // App/User Refusal Reason
	pkt[9] = 0x00 // System Refusal Reason
	binary.BigEndian.PutUint16(pkt[10:12], uint16(dataLen))
	copy(pkt[12:], refuseDesc)
	return pkt
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
