package protocol

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"nettrap/internal/crypto"
	"nettrap/internal/model"
)

var commonWebScanPrefixes = []string{
	"/.env", "/.git", "/.svn", "/actuator", "/swagger", "/v2/api-docs",
	"/phpmyadmin", "/pma", "/wp-admin", "/wp-login.php", "/xmlrpc.php",
	"/manager/html", "/jmx-console", "/console", "/weaver", "/seeyon",
	"/cgi-bin/", "/shell", "/cmd", "/eval", "/vendor/phpunit", "/config.php",
	"/backup", "/.DS_Store", "/solr/", "/druid/", "/api/v1/pods",
}

var htmlPortalPaths = map[string]struct{}{
	"/":            {},
	"/index.html":  {},
	"/index.htm":   {},
	"/login":       {},
	"/login.html":  {},
	"/admin":       {},
	"/admin/":      {},
	"/admin/login": {},
	"/portal":      {},
	"/auth/login":  {},
	"/user/login":  {},
}

var (
	static400Body   = []byte(`{"error":"Bad Request"}`)
	static403Body   = []byte(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1><hr><p>Access Denied</p></center></body></html>`)
	static404Body   = []byte(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1><hr></center></body></html>`)
	static401JSONEn = []byte(`{"code":401,"status":"error","message":"Invalid username or password. Please try again. (AUTH-401)"}`)
	static401JSONZh = []byte(`{"code":401,"status":"error","message":"账号或密码错误，请核对后重新输入 (AUTH-401)"}`)
	staticRobots    = []byte("User-agent: *\nDisallow: /admin/\nDisallow: /login\nDisallow: /api/\n")
)

// HandleHTTP serves the low-interaction HTTP/HTTPS/Nacos honeypot strictly from memory.
// Probe-side security guarantees:
// 1. Zero filesystem access (never opens paths from URL; 100% immune to directory traversal / LFI).
// 2. Zero server-side template execution (uploaded HTML is served as immutable static bytes; 100% immune to SSTI / RCE).
// 3. Strict bounded read (header + body cap) & write deadlines (immune to Slowloris, Giant-Header OOM, and TCP Zero-Window tarpits).
// 4. CRLF-sanitized response headers + nosniff/frame protections + automatic password redaction in telemetry.
func HandleHTTP(cc *ConnContext, isTLS bool, isNacos bool) {
	conn := cc.Conn
	readTimeout := time.Duration(cc.Honeypot.ReadTimeoutSeconds) * time.Second
	if readTimeout <= 0 {
		readTimeout = 10 * time.Second
	}
	writeTimeout := time.Duration(cc.Honeypot.WriteTimeoutSeconds) * time.Second
	if writeTimeout <= 0 {
		writeTimeout = 10 * time.Second
	}

	var tlsVersion, tlsSNI string
	tlsInfo := map[string]any{}

	if isTLS {
		if cc.TLSConfig == nil {
			ev := NewBaseEvent(cc, model.EventProtocolAnomaly, model.LevelMedium)
			ev.RequestSummary = "HTTPS 监听器缺少可用 TLS 配置"
			cc.Emit(ev)
			return
		}
		hsTimeout := readTimeout
		if hsTimeout > 8*time.Second {
			hsTimeout = 8 * time.Second
		}
		tlsConn := tls.Server(conn, cc.TLSConfig)
		_ = tlsConn.SetDeadline(time.Now().Add(hsTimeout))
		if err := tlsConn.Handshake(); err != nil {
			ev := NewBaseEvent(cc, model.EventProtocolAnomaly, model.LevelLow)
			ev.RequestSummary = "TLS 握手探测或异常中断: " + truncateStr(err.Error(), 120)
			ev.Tags = append(ev.Tags, "tls_probe")
			cc.Emit(ev)
			return
		}
		st := tlsConn.ConnectionState()
		tlsVersion = tlsVersionName(st.Version)
		tlsSNI = st.ServerName
		tlsInfo["cipher_suite"] = tls.CipherSuiteName(st.CipherSuite)
		tlsInfo["negotiated_protocol"] = st.NegotiatedProtocol
		tlsInfo["sni"] = st.ServerName
		conn = tlsConn
	}

	maxBody := cc.Honeypot.MaxHTTPBodyBytes
	if maxBody <= 0 {
		maxBody = 65536
	}
	maxWireBytes := int64(MaxHTTPHeaderBytes) + maxBody

	_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
	limitedConn := io.LimitReader(conn, maxWireBytes)
	br := bufio.NewReaderSize(limitedConn, 8192)
	peek, err := br.Peek(8)
	if err != nil && len(peek) == 0 {
		ev := NewBaseEvent(cc, model.EventTCPConnection, model.LevelInfo)
		ev.TLSVersion = tlsVersion
		ev.TLSSNI = tlsSNI
		ev.TLSInfo = tlsInfo
		ev.RequestSummary = "HTTP/HTTPS 端口空连接探测"
		cc.Emit(ev)
		return
	}

	req, err := http.ReadRequest(br)
	if err != nil {
		rawBuf, _ := io.ReadAll(io.LimitReader(br, 1024))
		ev := NewBaseEvent(cc, model.EventProtocolAnomaly, model.LevelMedium)
		ev.TLSVersion = tlsVersion
		ev.TLSSNI = tlsSNI
		ev.TLSInfo = tlsInfo
		ev.RequestSummary = "非标准或畸形 HTTP 协议探测"
		ev.RawDataSummary = crypto.RedactText(SafePayloadSummary(rawBuf, cc.Honeypot.MaxSummaryBytes), cc.Honeypot.MaxSummaryBytes)
		ev.Tags = append(ev.Tags, "http_anomaly")
		cc.Emit(ev)
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_ = writeRawHTTPBytes(conn, 400, cc.Listener.Banner, "application/json; charset=utf-8", static400Body, false)
		return
	}
	defer req.Body.Close()

	if len(req.Header) > MaxHTTPHeaderCount {
		ev := NewBaseEvent(cc, model.EventProtocolAnomaly, model.LevelMedium)
		ev.TLSVersion = tlsVersion
		ev.TLSSNI = tlsSNI
		ev.TLSInfo = tlsInfo
		ev.RequestMethod = truncateStr(req.Method, 16)
		ev.RequestURI = truncateStr(req.URL.Path, 256)
		ev.RequestSummary = fmt.Sprintf("HTTP 请求头数量超限 (%d)", len(req.Header))
		ev.Tags = append(ev.Tags, "http_header_flood")
		cc.Emit(ev)
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_ = writeRawHTTPBytes(conn, 431, cc.Listener.Banner, "application/json; charset=utf-8", []byte(`{"error":"Request Header Fields Too Large"}`), req.Method == http.MethodHead)
		return
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(req.Body, maxBody))
	bodySummary := crypto.RedactText(SafePayloadSummary(bodyBytes, cc.Honeypot.MaxSummaryBytes), cc.Honeypot.MaxSummaryBytes)

	headers := make(map[string]string, len(req.Header))
	authSubmitted := false
	for k, vals := range req.Header {
		joined := strings.Join(vals, "; ")
		kl := strings.ToLower(k)
		if kl == "authorization" || kl == "cookie" || kl == "x-access-token" || kl == "proxy-authorization" {
			if kl == "authorization" {
				authSubmitted = true
			}
			headers[k] = crypto.RedactSecretSummary(joined)
		} else {
			if len(joined) > 256 {
				joined = joined[:256]
			}
			headers[k] = joined
		}
	}

	uriPath := req.URL.Path
	if uriPath == "" {
		uriPath = "/"
	}
	lowerURI := strings.ToLower(uriPath)
	rawURI := req.URL.RequestURI()
	queryStr := crypto.RedactText(req.URL.RawQuery, 512)

	authUsername, hasBodyCreds := extractHTTPAuthCredential(req, bodyBytes)
	if hasBodyCreds {
		authSubmitted = true
	}

	evType := model.EventHTTPRequest
	level := model.LevelLow
	var tags []string
	statusCode := 404
	respType := "text/html; charset=utf-8"
	respBody := static404Body
	isHead := strings.EqualFold(req.Method, http.MethodHead)

	// Active HTML page (custom uploaded HTML for this listener/global, or built-in simulated Admin Login Page)
	activeHTML := cc.CustomHTML
	usingCustomHTML := len(activeHTML) > 0
	if !usingCustomHTML {
		activeHTML = DefaultAdminLoginBytes()
	}

	if isNacos || strings.HasPrefix(lowerURI, "/nacos") {
		evType = model.EventNacosProbe
		level = model.LevelMedium
		tags = append(tags, "nacos_probe")
		respType = "application/json; charset=utf-8"
		switch {
		case strings.Contains(lowerURI, "/v1/auth/users/login"):
			authSubmitted = true
			level = model.LevelHigh
			tags = append(tags, "nacos_auth_attempt")
			statusCode = 403
			respBody = []byte(`{"code":403,"message":"unknown user!"}`)
		case strings.Contains(lowerURI, "/v1/auth/users"):
			level = model.LevelHigh
			tags = append(tags, "nacos_user_enum")
			statusCode = 403
			respBody = []byte(`{"code":403,"message":"access denied"}`)
		case strings.Contains(lowerURI, "/v1/cs/configs"):
			level = model.LevelHigh
			tags = append(tags, "nacos_config_probe")
			statusCode = 403
			respBody = []byte(`{"code":403,"message":"no right"}`)
		default:
			statusCode = 200
			respBody = []byte(`{"status":"UP","version":"2.2.3"}`)
		}
	} else {
		isScanPath := false
		if strings.Contains(lowerURI, "..") || strings.Contains(strings.ToLower(rawURI), "%2e%2e") || strings.Contains(lowerURI, "\\") {
			isScanPath = true
			statusCode = 403
			respBody = static403Body
			tags = append(tags, "path_traversal_attempt")
		} else {
			for _, p := range commonWebScanPrefixes {
				if strings.HasPrefix(lowerURI, strings.ToLower(p)) {
					isScanPath = true
					break
				}
			}
		}

		if isScanPath {
			evType = model.EventWebPathScan
			level = model.LevelMedium
			tags = append(tags, "web_scan_path")
		} else if lowerURI == "/favicon.ico" {
			statusCode = 204
			respType = "image/x-icon"
			respBody = nil
		} else if lowerURI == "/robots.txt" && (req.Method == http.MethodGet || isHead) {
			statusCode = 200
			respType = "text/plain; charset=utf-8"
			respBody = staticRobots
		} else if req.Method == http.MethodPost || req.Method == http.MethodPut {
			// Handle credential/form POST to built-in or custom uploaded HTML form (e.g. /login, /, /api/login, /auth, etc.)
			if authSubmitted || isPortalPath(lowerURI) || strings.Contains(lowerURI, "login") || strings.Contains(lowerURI, "auth") || strings.Contains(lowerURI, "signin") {
				authSubmitted = true
				if level == model.LevelLow {
					level = model.LevelMedium
				}
				statusCode = 401
				if prefersJSONResponse(req) {
					respType = "application/json; charset=utf-8"
					if prefersChineseLang(req) {
						respBody = static401JSONZh
					} else {
						respBody = static401JSONEn
					}
				} else if usingCustomHTML {
					respType = "text/html; charset=utf-8"
					respBody = activeHTML
				} else {
					respType = "text/html; charset=utf-8"
					respBody = DefaultAdminLoginErrorBytes()
				}
			}
		} else if isPortalPath(lowerURI) && (req.Method == http.MethodGet || isHead) {
			statusCode = 200
			respType = "text/html; charset=utf-8"
			respBody = activeHTML
		}
	}

	lowerRaw := strings.ToLower(rawURI)
	lowerUA := strings.ToLower(req.UserAgent())
	if strings.Contains(lowerRaw, "${jndi:") || strings.Contains(lowerUA, "${jndi:") ||
		strings.Contains(lowerRaw, "union%20select") || strings.Contains(lowerRaw, "union+select") ||
		strings.Contains(lowerRaw, "/etc/passwd") || strings.Contains(lowerRaw, "win.ini") ||
		strings.Contains(lowerRaw, "<script") || strings.Contains(lowerRaw, "%3cscript") {
		evType = model.EventSuspiciousAttack
		level = model.LevelHigh
		tags = append(tags, "exploit_payload")
		if statusCode == 200 {
			statusCode = 403
			respType = "text/html; charset=utf-8"
			respBody = static403Body
		}
	}

	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_ = writeRawHTTPBytes(conn, statusCode, cc.Listener.Banner, respType, respBody, isHead)

	ev := NewBaseEvent(cc, evType, level)
	ev.RequestMethod = truncateStr(req.Method, 16)
	ev.RequestURI = truncateStr(uriPath, 512)
	ev.QueryString = queryStr
	ev.UserAgent = truncateStr(req.UserAgent(), 256)
	ev.Referer = crypto.RedactText(truncateStr(req.Referer(), 256), 256)
	ev.Hostname = truncateStr(req.Host, 128)
	ev.Headers = headers
	ev.TLSVersion = tlsVersion
	ev.TLSSNI = tlsSNI
	ev.TLSInfo = tlsInfo
	ev.StatusCode = statusCode
	ev.BodySize = int64(len(bodyBytes))
	if authUsername != "" {
		ev.AuthUsername = authUsername
	}
	if authSubmitted {
		ev.AuthAttempts = 1
		tags = append(tags, "http_auth_attempt")
	}
	ev.Tags = tags
	if authUsername != "" {
		ev.RequestSummary = fmt.Sprintf("%s %s [账号尝试: %s] (HTTP %d, UA=%s)", req.Method, truncateStr(rawURI, 100), authUsername, statusCode, truncateStr(req.UserAgent(), 50))
	} else {
		ev.RequestSummary = fmt.Sprintf("%s %s (HTTP %d, UA=%s)", req.Method, truncateStr(rawURI, 120), statusCode, truncateStr(req.UserAgent(), 60))
	}
	if bodySummary != "" {
		ev.RawDataSummary = bodySummary
	} else {
		var hb bytes.Buffer
		fmt.Fprintf(&hb, "%s %s %s\nHost: %s", req.Method, truncateStr(rawURI, 160), req.Proto, truncateStr(req.Host, 128))
		ev.RawDataSummary = hb.String()
	}
	cc.Emit(ev)
}

func isPortalPath(lowerURI string) bool {
	_, ok := htmlPortalPaths[lowerURI]
	return ok
}

func prefersJSONResponse(req *http.Request) bool {
	accept := strings.ToLower(req.Header.Get("Accept"))
	ct := strings.ToLower(req.Header.Get("Content-Type"))
	xhr := strings.ToLower(req.Header.Get("X-Requested-With"))
	if strings.Contains(accept, "application/json") || strings.Contains(ct, "application/json") || xhr == "xmlhttprequest" {
		return true
	}
	return false
}

// prefersChineseLang returns true only when Accept-Language's primary tag starts with "zh";
// missing or non-Chinese headers default to English.
func prefersChineseLang(req *http.Request) bool {
	al := strings.ToLower(strings.TrimSpace(req.Header.Get("Accept-Language")))
	return strings.HasPrefix(al, "zh")
}

// extractHTTPAuthCredential safely extracts a sanitized username (never the plaintext password)
// from Basic Auth, application/x-www-form-urlencoded, or JSON login bodies.
func extractHTTPAuthCredential(req *http.Request, body []byte) (username string, hasCred bool) {
	if u, p, ok := req.BasicAuth(); ok && (u != "" || p != "") {
		return sanitizeCredentialField(u), true
	}
	if len(body) == 0 {
		return "", false
	}
	sample := body
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	lowerSample := strings.ToLower(string(sample))
	if strings.Contains(lowerSample, "password=") || strings.Contains(lowerSample, "passwd=") ||
		strings.Contains(lowerSample, "pwd=") || strings.Contains(lowerSample, `"password"`) ||
		strings.Contains(lowerSample, `"passwd"`) || strings.Contains(lowerSample, `"pwd"`) {
		hasCred = true
	}

	ct := strings.ToLower(req.Header.Get("Content-Type"))
	trimmed := bytes.TrimSpace(sample)
	if strings.Contains(ct, "application/json") || (len(trimmed) > 1 && trimmed[0] == '{') {
		var m map[string]any
		if json.Unmarshal(trimmed, &m) == nil {
			for _, k := range []string{"username", "user", "account", "login", "email", "userName", "loginName", "admin"} {
				if v, ok := m[k]; ok {
					if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
						username = sanitizeCredentialField(s)
						break
					}
				}
			}
			for _, pk := range []string{"password", "passwd", "pwd", "pass", "secret"} {
				if _, ok := m[pk]; ok {
					hasCred = true
					break
				}
			}
			if username != "" {
				hasCred = true
			}
			return username, hasCred
		}
	}

	if strings.Contains(ct, "application/x-www-form-urlencoded") || bytes.Contains(sample, []byte("=")) {
		if vals, err := url.ParseQuery(string(sample)); err == nil {
			for _, k := range []string{"username", "user", "account", "login", "userid", "uname", "email", "admin", "name"} {
				if v := strings.TrimSpace(vals.Get(k)); v != "" {
					username = sanitizeCredentialField(v)
					break
				}
			}
			for _, pk := range []string{"password", "passwd", "pwd", "pass", "user_pass"} {
				if vals.Has(pk) {
					hasCred = true
					break
				}
			}
			if username != "" && (hasCred || req.Method == http.MethodPost) {
				hasCred = true
			}
		}
	}
	return username, hasCred
}

func sanitizeCredentialField(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= 64 {
			break
		}
		if r >= 32 && r != 127 && r != '<' && r != '>' && r != '"' && r != '\'' {
			b.WriteRune(r)
			count++
		}
	}
	return b.String()
}

func sanitizeHeaderToken(s string, fallback string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 || r < 32 || r == 127 {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 120 {
		s = s[:120]
	}
	if s == "" {
		return fallback
	}
	return s
}

func writeRawHTTPBytes(conn io.Writer, status int, serverBanner, contentType string, body []byte, headOnly bool) error {
	banner := sanitizeHeaderToken(serverBanner, "nginx")
	cType := sanitizeHeaderToken(contentType, "text/html; charset=utf-8")
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "OK"
	}

	var hdr bytes.Buffer
	hdr.Grow(320)
	fmt.Fprintf(&hdr, "HTTP/1.1 %d %s\r\n", status, statusText)
	fmt.Fprintf(&hdr, "Server: %s\r\n", banner)
	fmt.Fprintf(&hdr, "Date: %s\r\n", time.Now().UTC().Format(http.TimeFormat))
	if status != http.StatusNoContent {
		fmt.Fprintf(&hdr, "Content-Type: %s\r\n", cType)
		fmt.Fprintf(&hdr, "Content-Length: %d\r\n", len(body))
	}
	hdr.WriteString("Cache-Control: no-store, no-cache, must-revalidate\r\n")
	hdr.WriteString("X-Content-Type-Options: nosniff\r\n")
	hdr.WriteString("X-Frame-Options: SAMEORIGIN\r\n")
	hdr.WriteString("Connection: close\r\n\r\n")

	if _, err := conn.Write(hdr.Bytes()); err != nil {
		return err
	}
	if status == http.StatusNoContent || headOnly || len(body) == 0 {
		return nil
	}
	_, err := conn.Write(body)
	return err
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
