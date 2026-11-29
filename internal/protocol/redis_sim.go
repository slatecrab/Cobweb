package protocol

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
	"time"

	"nettrap/internal/crypto"
	"nettrap/internal/model"
)

var dangerousRedisCmds = map[string]struct{}{
	"CONFIG": {}, "SLAVEOF": {}, "REPLICAOF": {}, "MODULE": {},
	"FLUSHALL": {}, "FLUSHDB": {}, "EVAL": {}, "EVALSHA": {},
	"SCRIPT": {}, "SAVE": {}, "BGSAVE": {}, "DEBUG": {}, "SHUTDOWN": {},
}

func HandleRedis(cc *ConnContext) {
	_ = cc.Conn.SetDeadline(time.Now().Add(time.Duration(cc.Honeypot.MaxSessionSeconds) * time.Second))
	br := bufio.NewReaderSize(cc.Conn, 4096)

	var commands []string
	var summaries []string
	authAttempts := 0
	dangerousHit := false
	anomaly := false

	for step := 0; step < 16; step++ {
		_ = cc.Conn.SetReadDeadline(time.Now().Add(time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second))
		args, rawErr, eof := readRedisCommand(br)
		if eof {
			break
		}
		if rawErr != "" {
			anomaly = true
			summaries = append(summaries, rawErr)
			_, _ = cc.Conn.Write([]byte("-ERR Protocol error: invalid multibulk length\r\n"))
			break
		}
		if len(args) == 0 {
			continue
		}

		cmd := strings.ToUpper(args[0])
		commands = append(commands, cmd)
		if _, ok := dangerousRedisCmds[cmd]; ok {
			dangerousHit = true
		}

		switch cmd {
		case "PING":
			summaries = append(summaries, "PING")
			_, _ = cc.Conn.Write([]byte("+PONG\r\n"))
		case "AUTH":
			authAttempts++
			if len(args) >= 3 {
				summaries = append(summaries, fmt.Sprintf("AUTH %s %s", SafePayloadSummary([]byte(args[1]), 32), crypto.RedactSecretSummary(args[2])))
			} else if len(args) == 2 {
				summaries = append(summaries, "AUTH "+crypto.RedactSecretSummary(args[1]))
			} else {
				summaries = append(summaries, "AUTH")
			}
			_, _ = cc.Conn.Write([]byte("-WRONGPASS invalid username-password pair or user is disabled.\r\n"))
		case "INFO":
			summaries = append(summaries, strings.Join(args, " "))
			infoResp := "# Server\r\nredis_version:7.0.12\r\nos:Linux 6.1.0 x86_64\r\nrole:master\r\n"
			_, _ = cc.Conn.Write([]byte(fmt.Sprintf("$%d\r\n%s\r\n", len(infoResp), infoResp)))
		case "QUIT":
			summaries = append(summaries, "QUIT")
			_, _ = cc.Conn.Write([]byte("+OK\r\n"))
			goto finish
		default:
			redactedArgs := make([]string, len(args))
			for i, a := range args {
				redactedArgs[i] = SafePayloadSummary([]byte(a), 80)
			}
			summaries = append(summaries, strings.Join(redactedArgs, " "))
			_, _ = cc.Conn.Write([]byte("-NOAUTH Authentication required.\r\n"))
		}
	}

finish:
	evType := model.EventRedisProbe
	level := model.LevelLow
	tags := []string{"redis_probe"}

	switch {
	case dangerousHit:
		level = model.LevelCritical
		tags = append(tags, "dangerous_redis_cmd")
	case anomaly:
		evType = model.EventProtocolAnomaly
		level = model.LevelMedium
		tags = append(tags, "redis_anomaly")
	case authAttempts > 0:
		level = model.LevelMedium
		tags = append(tags, "redis_auth_attempt")
	case len(commands) == 0:
		evType = model.EventTCPConnection
		level = model.LevelInfo
	}

	ev := NewBaseEvent(cc, evType, level)
	ev.CommandType = strings.Join(uniqueStrings(commands), ",")
	ev.AuthAttempts = authAttempts
	ev.Tags = tags
	if dangerousHit {
		ev.RequestSummary = fmt.Sprintf("Redis 高危命令探测 (%s)", ev.CommandType)
	} else if len(commands) > 0 {
		ev.RequestSummary = fmt.Sprintf("Redis 协议探测 (%s)", ev.CommandType)
	} else if anomaly {
		ev.RequestSummary = "Redis 端口收到异常非 RESP 协议载荷"
	} else {
		ev.RequestSummary = "Redis 端口连接探测"
	}
	ev.RawDataSummary = truncateStr(strings.Join(summaries, " | "), cc.Honeypot.MaxSummaryBytes)
	cc.Emit(ev)
}

func readRedisCommand(br *bufio.Reader) (args []string, anomalySummary string, eof bool) {
	line, err := br.ReadString('\n')
	if err != nil && line == "" {
		return nil, "", true
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, "", err != nil
	}
	if strings.HasPrefix(line, "*") {
		cnt, convErr := strconv.Atoi(line[1:])
		if convErr != nil || cnt < 1 || cnt > 32 {
			return nil, SafePayloadSummary([]byte(line), 120), false
		}
		out := make([]string, 0, cnt)
		for i := 0; i < cnt; i++ {
			szLine, err := br.ReadString('\n')
			if err != nil {
				return nil, SafePayloadSummary([]byte(line), 120), false
			}
			szLine = strings.TrimRight(szLine, "\r\n")
			if !strings.HasPrefix(szLine, "$") {
				return nil, SafePayloadSummary([]byte(szLine), 120), false
			}
			sz, err := strconv.Atoi(szLine[1:])
			if err != nil || sz < 0 || sz > 4096 {
				return nil, SafePayloadSummary([]byte(szLine), 120), false
			}
			buf := make([]byte, sz+2)
			n, _ := br.Read(buf)
			if n >= sz {
				out = append(out, string(buf[:sz]))
			} else {
				out = append(out, string(buf[:n]))
			}
		}
		return out, "", false
	}
	if strings.HasPrefix(line, "GET ") || strings.HasPrefix(line, "POST ") || strings.HasPrefix(line, "SSH-") {
		return nil, SafePayloadSummary([]byte(line), 160), false
	}
	fields := strings.Fields(line)
	return fields, "", false
}
