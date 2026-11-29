package notify

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"nettrap/internal/model"
)

type smtpConfig struct {
	Host     string
	Port     int
	User     string
	Password string
	From     string
	To       []string
	TLSMode  string // "ssl" (465 implicit TLS), "starttls" (587), "none" (25 local relay)
}

// loginAuth implements SMTP AUTH LOGIN for providers (e.g. 163/126/Exchange) that require LOGIN over PLAIN.
type loginAuth struct {
	username, password string
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", []byte{}, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	prompt := strings.ToLower(strings.TrimSpace(string(fromServer)))
	switch {
	case strings.Contains(prompt, "user"):
		return []byte(a.username), nil
	case strings.Contains(prompt, "pass"):
		return []byte(a.password), nil
	default:
		return nil, fmt.Errorf("unexpected SMTP AUTH LOGIN challenge: %s", prompt)
	}
}

func extractSMTPConfig(headers map[string]string, password string) (*smtpConfig, string, error) {
	if headers == nil {
		return nil, "", errors.New("请填写完整的 SMTP 邮件服务器配置")
	}
	host := strings.TrimSpace(headers["smtp_host"])
	if host == "" || strings.ContainsAny(host, " \r\n\t") {
		return nil, "", errors.New("请填写有效的 SMTP 服务器地址 (例如 smtp.qq.com)")
	}
	port := 465
	if pStr := strings.TrimSpace(headers["smtp_port"]); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, "", errors.New("SMTP 端口必须在 1 ~ 65535 之间 (常用 465 或 587)")
		}
		port = p
	}

	user := strings.TrimSpace(headers["smtp_user"])
	from := strings.TrimSpace(headers["smtp_from"])
	if from == "" {
		from = user
	}
	if from == "" {
		return nil, "", errors.New("请填写发件人邮箱地址")
	}
	parsedFrom, err := mail.ParseAddress(from)
	if err != nil || strings.ContainsAny(from, "\r\n") {
		return nil, "", fmt.Errorf("发件人邮箱格式无效: %s", from)
	}

	rawTo := strings.ReplaceAll(headers["smtp_to"], ";", ",")
	rawTo = strings.ReplaceAll(rawTo, "\n", ",")
	var recipients []string
	for _, item := range strings.Split(rawTo, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.ContainsAny(item, "\r\n") {
			return nil, "", errors.New("收件人邮箱包含非法字符")
		}
		addr, err := mail.ParseAddress(item)
		if err != nil {
			return nil, "", fmt.Errorf("收件人邮箱格式无效: %s", item)
		}
		recipients = append(recipients, addr.Address)
	}
	if len(recipients) == 0 {
		return nil, "", errors.New("请至少填写一个收件人邮箱地址")
	}

	tlsMode := strings.ToLower(strings.TrimSpace(headers["smtp_tls"]))
	if tlsMode == "" {
		if port == 465 {
			tlsMode = "ssl"
		} else if port == 587 {
			tlsMode = "starttls"
		} else {
			tlsMode = "starttls"
		}
	}
	if tlsMode != "ssl" && tlsMode != "starttls" && tlsMode != "none" {
		return nil, "", errors.New("SMTP 加密方式必须为 ssl、starttls 或 none")
	}

	scheme := "smtp"
	if tlsMode == "ssl" {
		scheme = "smtps"
	}
	summaryURL := fmt.Sprintf("%s://%s:%d -> %s", scheme, host, port, strings.Join(recipients, ","))

	return &smtpConfig{
		Host:     host,
		Port:     port,
		User:     user,
		Password: password,
		From:     parsedFrom.Address,
		To:       recipients,
		TLSMode:  tlsMode,
	}, summaryURL, nil
}

func (s *Service) validateSMTPHost(host string, allowLAN bool) error {
	for _, allowed := range s.cfg.Security.WebhookAllowedHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return nil
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return s.checkIPAllowedWithLAN(ip, allowLAN)
	}
	if !s.cfg.Security.WebhookAllowPrivateNetwork && !allowLAN {
		hl := strings.ToLower(host)
		if hl == "localhost" || strings.HasSuffix(hl, ".local") || strings.HasSuffix(hl, ".internal") {
			return errors.New("SSRF 防护拦截：默认禁止连接本地保留主机名，如为自建邮局请开启【允许局域网内网地址】")
		}
	}
	return nil
}

func (s *Service) deliverEmail(sc *smtpConfig, allowLAN bool, sysName string, a *model.Alert, srcPort int, svcStr, riskLevel, detailLink string) error {
	timeout := time.Duration(s.cfg.Security.WebhookTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	hostAllowed := false
	for _, allowed := range s.cfg.Security.WebhookAllowedHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), sc.Host) {
			hostAllowed = true
			break
		}
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, sc.Host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("SMTP 服务器 DNS 解析失败: %w", err)
	}
	var selectedIP net.IP
	for _, ipAddr := range ips {
		if hostAllowed || s.checkIPAllowedWithLAN(ipAddr.IP, allowLAN) == nil {
			selectedIP = ipAddr.IP
			break
		}
	}
	if selectedIP == nil {
		return fmt.Errorf("SSRF 防护拦截：目标 SMTP 地址不允许访问 (%s)", ips[0].IP.String())
	}

	targetAddr := net.JoinHostPort(selectedIP.String(), strconv.Itoa(sc.Port))
	dialer := &net.Dialer{Timeout: timeout}

	var rawConn net.Conn
	if sc.TLSMode == "ssl" {
		rawConn, err = tls.DialWithDialer(dialer, "tcp", targetAddr, &tls.Config{
			ServerName: sc.Host,
			MinVersion: tls.VersionTLS12,
		})
	} else {
		rawConn, err = dialer.DialContext(ctx, "tcp", targetAddr)
	}
	if err != nil {
		return fmt.Errorf("连接 SMTP 服务器失败: %w", err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	defer rawConn.Close()

	client, err := smtp.NewClient(rawConn, sc.Host)
	if err != nil {
		return fmt.Errorf("SMTP 握手失败: %w", err)
	}
	defer client.Close()

	if sc.TLSMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: sc.Host, MinVersion: tls.VersionTLS12}); err != nil {
				return fmt.Errorf("SMTP STARTTLS 加密升级失败: %w", err)
			}
		} else {
			return errors.New("目标 SMTP 服务器不支持 STARTTLS，请改用 465 SSL 模式")
		}
	}

	if sc.User != "" && sc.Password != "" {
		_, mechs := client.Extension("AUTH")
		upperMechs := strings.ToUpper(mechs)
		var auth smtp.Auth
		if strings.Contains(upperMechs, "LOGIN") && !strings.Contains(upperMechs, "PLAIN") {
			auth = &loginAuth{username: sc.User, password: sc.Password}
		} else {
			auth = smtp.PlainAuth("", sc.User, sc.Password, sc.Host)
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP 账号/授权码认证失败: %w", err)
		}
	}

	if err := client.Mail(sc.From); err != nil {
		return fmt.Errorf("SMTP MAIL FROM 失败: %w", err)
	}
	for _, rcpt := range sc.To {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("SMTP RCPT TO (%s) 失败: %w", rcpt, err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA 阶段失败: %w", err)
	}
	msgBytes := buildEmailMIMEMessage(sc.From, sc.To, sysName, a, srcPort, svcStr, riskLevel, detailLink)
	if _, err := wc.Write(msgBytes); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	_ = client.Quit()
	return nil
}

func buildEmailMIMEMessage(from string, to []string, sysName string, a *model.Alert, srcPort int, svcStr, riskLevel, detailLink string) []byte {
	subjRaw := fmt.Sprintf("[%s] [%s] %s", sysName, a.AlertLevel, a.Title)
	encodedSubj := mime.BEncoding.Encode("utf-8", subjRaw)
	fromHeader := fmt.Sprintf("%s <%s>", mime.BEncoding.Encode("utf-8", sysName), from)

	badgeColor := "#3b82f6"
	switch a.AlertLevel {
	case model.LevelCritical:
		badgeColor = "#dc2626"
	case model.LevelHigh:
		badgeColor = "#ea580c"
	case model.LevelMedium:
		badgeColor = "#d97706"
	}

	probeDisplay := a.ProbeName
	if probeDisplay == "" {
		probeDisplay = a.ProbeID
	}
	htmlBody := fmt.Sprintf(`<!DOCTYPE html>
<html>
<body style="margin:0;padding:20px;background:#0f172a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#e2e8f0;">
  <div style="max-width:620px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:10px;overflow:hidden;">
    <div style="padding:16px 20px;background:#0f172a;border-bottom:1px solid #334155;">
      <span style="display:inline-block;padding:3px 8px;border-radius:4px;background:%s;color:#fff;font-size:12px;font-weight:700;margin-right:8px;">%s</span>
      <strong style="font-size:16px;color:#f8fafc;">%s</strong>
    </div>
    <div style="padding:18px 20px;font-size:14px;line-height:1.7;">
      <div><strong>监测系统：</strong>%s</div>
      <div><strong>上报探针：</strong>%s</div>
      <div><strong>事件类型：</strong>%s</div>
      <div><strong>来源地址：</strong><code>%s:%d</code></div>
      <div><strong>目标服务：</strong><code>%s:%d (%s)</code></div>
      <div><strong>事件数量：</strong>%d</div>
      <div><strong>风险评分：</strong>%.2f (%s)</div>
      <div><strong>发生时间：</strong>%s</div>
      <div style="margin-top:10px;padding:10px 12px;background:#0f172a;border-radius:6px;color:#cbd5e1;">
        <strong>行为摘要：</strong>%s
      </div>
      <div style="margin-top:16px;">
        <a href="%s" style="display:inline-block;padding:8px 16px;background:#0284c7;color:#ffffff;text-decoration:none;border-radius:6px;font-size:13px;">打开控制台查看详情</a>
      </div>
    </div>
  </div>
</body>
</html>`,
		badgeColor,
		html.EscapeString(a.AlertLevel),
		html.EscapeString(a.Title),
		html.EscapeString(sysName),
		html.EscapeString(probeDisplay),
		html.EscapeString(a.EventType),
		html.EscapeString(a.SourceIP), srcPort,
		html.EscapeString(a.DestinationIP), a.DestinationPort, html.EscapeString(svcStr),
		a.EventCount,
		a.RiskScore, html.EscapeString(riskLevel),
		html.EscapeString(a.LastSeen.Format("2006-01-02 15:04:05 UTC")),
		html.EscapeString(a.Summary),
		html.EscapeString(detailLink),
	)

	b64 := base64.StdEncoding.EncodeToString([]byte(htmlBody))
	var wrapped strings.Builder
	for i := 0; i < len(b64); i += 76 {
		end := i + 76
		if end > len(b64) {
			end = len(b64)
		}
		wrapped.WriteString(b64[i:end])
		wrapped.WriteString("\r\n")
	}

	var msg strings.Builder
	msg.WriteString("From: " + fromHeader + "\r\n")
	msg.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	msg.WriteString("Subject: " + encodedSubj + "\r\n")
	msg.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	msg.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	msg.WriteString(wrapped.String())
	return []byte(msg.String())
}
