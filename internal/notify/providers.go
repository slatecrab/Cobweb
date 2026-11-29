package notify

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nettrap/internal/model"
)

var supportedChannelTypes = map[string]struct{}{
	"email":    {},
	"bark":     {},
	"telegram": {},
	"ntfy":     {},
	"gotify":   {},
	"dingtalk": {},
	"feishu":   {},
	"webhook":  {},
}

func isInternalConfigHeader(k string) bool {
	kl := strings.ToLower(strings.TrimSpace(k))
	for _, prefix := range []string{"smtp_", "bark_", "tg_", "ntfy_", "gotify_"} {
		if strings.HasPrefix(kl, prefix) {
			return true
		}
	}
	return kl == "allow_lan" || kl == "proxy_url"
}

func normalizeBaseHTTPURL(raw string) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("服务地址必须为合法的 http:// 或 https:// URL")
	}
	return s, nil
}

// validateAndNormalizeProvider validates Bark / Telegram / ntfy / Gotify inputs on Create/Update,
// returning normalized (webhookSummaryURL, normalizedSecret, error).
func (s *Service) validateAndNormalizeProvider(chType string, headers map[string]string, secret string, hasExistingSecret bool) (string, string, error) {
	if headers == nil {
		headers = map[string]string{}
	}
	allowLAN := headers["allow_lan"] == "true"
	secret = strings.TrimSpace(secret)

	if proxyRaw := strings.TrimSpace(headers["proxy_url"]); proxyRaw != "" {
		pu, err := url.Parse(proxyRaw)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https" && pu.Scheme != "socks5") || pu.Host == "" {
			return "", "", errors.New("代理地址格式错误，支持 http://、https:// 或 socks5://")
		}
	}

	switch chType {
	case "bark":
		srv := strings.TrimSpace(headers["bark_server"])
		if srv == "" {
			srv = "https://api.day.app"
		}
		// Smartly split if user pasted https://api.day.app/<device_key> into bark_server
		if u, err := url.Parse(strings.TrimRight(srv, "/")); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
			cleanPath := strings.Trim(u.Path, "/")
			if cleanPath != "" && !strings.Contains(cleanPath, "/") && cleanPath != "push" && secret == "" {
				secret = cleanPath
				u.Path = ""
				srv = u.String()
			}
		}
		base, err := normalizeBaseHTTPURL(srv)
		if err != nil {
			return "", "", fmt.Errorf("Bark 服务器地址无效: %w", err)
		}
		if err := s.validateURLWithLANOption(base, allowLAN); err != nil {
			return "", "", err
		}
		if secret == "" && !hasExistingSecret {
			return "", "", errors.New("请填写 Bark Device Key (设备推送码)")
		}
		headers["bark_server"] = base
		if headers["bark_level"] == "" {
			headers["bark_level"] = "timeSensitive"
		}
		return base + "/push (Bark iOS)", secret, nil

	case "telegram":
		apiBase := strings.TrimSpace(headers["tg_api_base"])
		if apiBase == "" {
			apiBase = "https://api.telegram.org"
		}
		base, err := normalizeBaseHTTPURL(apiBase)
		if err != nil {
			return "", "", fmt.Errorf("Telegram API 地址无效: %w", err)
		}
		if err := s.validateURLWithLANOption(base, allowLAN); err != nil {
			return "", "", err
		}
		chatID := strings.TrimSpace(headers["tg_chat_id"])
		if chatID == "" {
			return "", "", errors.New("请填写 Telegram Chat ID (个人 ID 或群组 -100... ID)")
		}
		if strings.HasPrefix(strings.ToLower(secret), "bot") && strings.Contains(secret, ":") {
			secret = secret[3:]
		}
		if secret == "" && !hasExistingSecret {
			return "", "", errors.New("请填写 Telegram Bot Token (由 @BotFather 生成)")
		}
		headers["tg_api_base"] = base
		headers["tg_chat_id"] = chatID
		return fmt.Sprintf("%s -> chat:%s", base, chatID), secret, nil

	case "ntfy":
		srv := strings.TrimSpace(headers["ntfy_server"])
		if srv == "" {
			srv = "https://ntfy.sh"
		}
		base, err := normalizeBaseHTTPURL(srv)
		if err != nil {
			return "", "", fmt.Errorf("ntfy 服务器地址无效: %w", err)
		}
		if err := s.validateURLWithLANOption(base, allowLAN); err != nil {
			return "", "", err
		}
		topic := strings.Trim(strings.TrimSpace(headers["ntfy_topic"]), "/")
		if topic == "" || strings.ContainsAny(topic, " /?#\r\n") {
			return "", "", errors.New("请填写合法的 ntfy 订阅主题 (Topic 名称，不含斜杠和空格)")
		}
		headers["ntfy_server"] = base
		headers["ntfy_topic"] = topic
		return fmt.Sprintf("%s/%s", base, topic), secret, nil

	case "gotify":
		srv := strings.TrimSpace(headers["gotify_server"])
		base, err := normalizeBaseHTTPURL(srv)
		if err != nil {
			return "", "", errors.New("请填写合法的 Gotify 服务地址 (如 http://192.168.1.10:8070)")
		}
		if err := s.validateURLWithLANOption(base, allowLAN); err != nil {
			return "", "", err
		}
		if secret == "" && !hasExistingSecret {
			return "", "", errors.New("请填写 Gotify 应用令牌 (App Token)")
		}
		headers["gotify_server"] = base
		return base + "/message (Gotify)", secret, nil
	}

	return "", secret, nil
}

func buildProviderPayload(ch *model.NotificationChannel, secret, sysName string, a *model.Alert, srcPort int, svcStr, riskLevel, detailLink string) ([]byte, map[string]string, string, error) {
	hdr := ch.Headers
	if hdr == nil {
		hdr = map[string]string{}
	}
	probeDisplay := a.ProbeName
	if probeDisplay == "" {
		probeDisplay = a.ProbeID
	}
	tsStr := a.LastSeen.Format("2006-01-02 15:04:05 UTC")
	plainSummary := fmt.Sprintf(
		"探针: %s\n类型: %s\n来源: %s:%d\n目标: %s:%d (%s)\n事件数: %d | 风险分: %.1f (%s)\n时间: %s\n摘要: %s",
		probeDisplay, a.EventType, a.SourceIP, srcPort, a.DestinationIP, a.DestinationPort, svcStr,
		a.EventCount, a.RiskScore, riskLevel, tsStr, a.Summary,
	)

	outHeaders := map[string]string{}

	switch ch.ChannelType {
	case "bark":
		base := strings.TrimRight(hdr["bark_server"], "/")
		if base == "" {
			base = "https://api.day.app"
		}
		if secret == "" {
			return nil, nil, "", errors.New("Bark Device Key 为空")
		}
		lvl := hdr["bark_level"]
		if lvl == "" {
			lvl = "timeSensitive"
		}
		payload := map[string]any{
			"device_key": secret,
			"title":      fmt.Sprintf("[%s] [%s] %s", sysName, a.AlertLevel, a.Title),
			"body":       plainSummary,
			"group":      "Cobweb蛛网",
			"level":      lvl,
			"url":        detailLink,
		}
		if sound := strings.TrimSpace(hdr["bark_sound"]); sound != "" {
			payload["sound"] = sound
		}
		if lvl == "critical" {
			payload["volume"] = 5
		}
		b, err := json.Marshal(payload)
		return b, outHeaders, base + "/push", err

	case "telegram":
		base := strings.TrimRight(hdr["tg_api_base"], "/")
		if base == "" {
			base = "https://api.telegram.org"
		}
		chatID := strings.TrimSpace(hdr["tg_chat_id"])
		if secret == "" || chatID == "" {
			return nil, nil, "", errors.New("Telegram Bot Token 或 Chat ID 未配置")
		}
		htmlMsg := fmt.Sprintf(
			"<b>[%s] [%s] %s</b>\n"+
				"• <b>上报探针:</b> %s\n"+
				"• <b>事件类型:</b> %s\n"+
				"• <b>来源地址:</b> <code>%s:%d</code>\n"+
				"• <b>目标服务:</b> <code>%s:%d (%s)</code>\n"+
				"• <b>事件数量:</b> %d | <b>风险分:</b> %.1f (%s)\n"+
				"• <b>发生时间:</b> %s\n"+
				"• <b>行为摘要:</b> %s\n"+
				"• <a href=\"%s\">打开控制台查看详情</a>",
			html.EscapeString(sysName), html.EscapeString(a.AlertLevel), html.EscapeString(a.Title),
			html.EscapeString(probeDisplay),
			html.EscapeString(a.EventType),
			html.EscapeString(a.SourceIP), srcPort,
			html.EscapeString(a.DestinationIP), a.DestinationPort, html.EscapeString(svcStr),
			a.EventCount, a.RiskScore, html.EscapeString(riskLevel),
			html.EscapeString(tsStr),
			html.EscapeString(a.Summary),
			html.EscapeString(detailLink),
		)
		payload := map[string]any{
			"chat_id":                  chatID,
			"text":                     htmlMsg,
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
		}
		if tid, err := strconv.Atoi(strings.TrimSpace(hdr["tg_topic_id"])); err == nil && tid > 0 {
			payload["message_thread_id"] = tid
		}
		b, err := json.Marshal(payload)
		return b, outHeaders, fmt.Sprintf("%s/bot%s/sendMessage", base, secret), err

	case "ntfy":
		base := strings.TrimRight(hdr["ntfy_server"], "/")
		if base == "" {
			base = "https://ntfy.sh"
		}
		topic := strings.TrimSpace(hdr["ntfy_topic"])
		if topic == "" {
			return nil, nil, "", errors.New("ntfy Topic 未配置")
		}
		prio := 3
		tags := []string{"spider_web"}
		switch a.AlertLevel {
		case model.LevelCritical:
			prio = 5
			tags = append(tags, "rotating_light")
		case model.LevelHigh:
			prio = 4
			tags = append(tags, "warning")
		case model.LevelLow, model.LevelInfo:
			prio = 2
		}
		payload := map[string]any{
			"topic":    topic,
			"title":    fmt.Sprintf("[%s] [%s] %s", sysName, a.AlertLevel, a.Title),
			"message":  plainSummary,
			"priority": prio,
			"tags":     tags,
			"click":    detailLink,
		}
		if secret != "" {
			if strings.Contains(secret, ":") {
				outHeaders["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(secret))
			} else {
				outHeaders["Authorization"] = "Bearer " + secret
			}
		}
		b, err := json.Marshal(payload)
		return b, outHeaders, base, err

	case "gotify":
		base := strings.TrimRight(hdr["gotify_server"], "/")
		if base == "" || secret == "" {
			return nil, nil, "", errors.New("Gotify 服务地址或 App Token 未配置")
		}
		prio := 5
		switch a.AlertLevel {
		case model.LevelCritical:
			prio = 10
		case model.LevelHigh:
			prio = 8
		case model.LevelLow, model.LevelInfo:
			prio = 3
		}
		md := fmt.Sprintf(
			"**上报探针**: %s  \n**事件类型**: %s  \n**来源地址**: `%s:%d`  \n**目标服务**: `%s:%d (%s)`  \n**风险评分**: %.1f (%s)  \n**行为摘要**: %s",
			probeDisplay, a.EventType, a.SourceIP, srcPort, a.DestinationIP, a.DestinationPort, svcStr, a.RiskScore, riskLevel, a.Summary,
		)
		payload := map[string]any{
			"title":    fmt.Sprintf("[%s] [%s] %s", sysName, a.AlertLevel, a.Title),
			"message":  md,
			"priority": prio,
			"extras": map[string]any{
				"client::display":      map[string]string{"contentType": "text/markdown"},
				"client::notification": map[string]any{"click": map[string]string{"url": detailLink}},
			},
		}
		outHeaders["X-Gotify-Key"] = secret
		b, err := json.Marshal(payload)
		return b, outHeaders, base + "/message", err
	}

	return nil, nil, "", fmt.Errorf("unsupported provider: %s", ch.ChannelType)
}

func (s *Service) httpClientForChannel(headers map[string]string) *http.Client {
	allowLAN := headers != nil && headers["allow_lan"] == "true"
	proxyRaw := ""
	if headers != nil {
		proxyRaw = strings.TrimSpace(headers["proxy_url"])
	}
	if !allowLAN && proxyRaw == "" {
		return s.safeHTTPClient()
	}

	timeout := time.Duration(s.cfg.Security.WebhookTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := s.safeHTTPClientWithLAN(allowLAN)
	if proxyRaw != "" {
		if pu, err := url.Parse(proxyRaw); err == nil {
			if tr, ok := client.Transport.(*http.Transport); ok {
				trClone := tr.Clone()
				// When explicit proxy is configured (e.g. domestic Clash/OpenWrt proxy for Telegram), let proxy dial upstream
				trClone.DialContext = nil
				trClone.Proxy = http.ProxyURL(pu)
				client.Transport = trClone
			}
		}
	}
	client.Timeout = timeout
	return client
}
