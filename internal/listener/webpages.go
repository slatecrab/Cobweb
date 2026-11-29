package listener

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"nettrap/internal/crypto"
	"nettrap/internal/model"
	"nettrap/internal/protocol"
	"nettrap/internal/storage"
)

const (
	WebScopeGlobal     = "global"
	DefaultWebPageHash = "builtin-default"
)

func ListenerWebScope(probeID string, port int) string {
	return fmt.Sprintf("listener:%s:%d", strings.TrimSpace(probeID), port)
}

func normalizeWebScope(scope string) (string, error) {
	s := strings.TrimSpace(scope)
	if s == "" || s == WebScopeGlobal {
		return WebScopeGlobal, nil
	}
	if strings.HasPrefix(s, "listener:") {
		parts := strings.Split(s, ":")
		if len(parts) != 3 || strings.TrimSpace(parts[1]) == "" {
			return "", errors.New("无效的监听器页面作用域格式")
		}
		port, err := strconv.Atoi(parts[2])
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("无效的监听器端口号")
		}
		return fmt.Sprintf("listener:%s:%d", strings.TrimSpace(parts[1]), port), nil
	}
	if strings.HasPrefix(s, "port:") {
		port, err := strconv.Atoi(strings.TrimPrefix(s, "port:"))
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("无效的端口页面作用域")
		}
		return fmt.Sprintf("port:%d", port), nil
	}
	return "", errors.New("不支持的页面作用域")
}

// reloadWebPagesMemoryCache refreshes the in-memory immutable []byte HTML cache on the Probe
// so incoming HTTP/HTTPS honeypot connections never query SQLite or touch the filesystem.
func (m *Manager) reloadWebPagesMemoryCache() {
	if m.store == nil {
		return
	}
	rows, err := m.store.ReadDB.Query(`SELECT scope, file_name, html_content FROM web_honeypot_pages`)
	if err != nil {
		return
	}
	defer rows.Close()

	var globalBytes []byte
	portBytes := make(map[int][]byte)
	customNames := make(map[string]string)

	for rows.Next() {
		var scope, fname, htmlStr string
		if rows.Scan(&scope, &fname, &htmlStr) != nil {
			continue
		}
		cleaned, vErr := protocol.ValidateCustomHTML(htmlStr)
		if vErr != nil {
			continue
		}
		customNames[scope] = fname
		if scope == WebScopeGlobal {
			globalBytes = []byte(cleaned)
		} else if strings.HasPrefix(scope, "port:") {
			if p, pErr := strconv.Atoi(strings.TrimPrefix(scope, "port:")); pErr == nil && p > 0 {
				portBytes[p] = []byte(cleaned)
			}
		} else if strings.HasPrefix(scope, "listener:") {
			parts := strings.Split(scope, ":")
			if len(parts) == 3 && (parts[1] == m.probeID || parts[1] == "local") {
				if p, pErr := strconv.Atoi(parts[2]); pErr == nil && p > 0 {
					portBytes[p] = []byte(cleaned)
				}
			}
		}
	}

	m.pageMu.Lock()
	m.globalHTML = globalBytes
	m.portHTML = portBytes
	m.pageNames = customNames
	m.pageMu.Unlock()
}

// ResolveHTMLForPort performs an O(1) lock-protected memory lookup for HTTP/HTTPS honeypot connections.
func (m *Manager) ResolveHTMLForPort(port int) []byte {
	m.pageMu.RLock()
	defer m.pageMu.RUnlock()
	if b, ok := m.portHTML[port]; ok && len(b) > 0 {
		return b
	}
	return m.globalHTML
}

func (m *Manager) customPageNameFor(probeID string, port int) string {
	m.pageMu.RLock()
	defer m.pageMu.RUnlock()
	if name, ok := m.pageNames[ListenerWebScope(probeID, port)]; ok && name != "" {
		return name
	}
	if name, ok := m.pageNames[fmt.Sprintf("port:%d", port)]; ok && name != "" {
		return name
	}
	return ""
}

// LoadLocalHTMLFile validates and imports a local single-page HTML file on Probe startup (-html flag).
func (m *Manager) LoadLocalHTMLFile(filePath string) error {
	st, err := os.Stat(filePath)
	if err != nil {
		return fmt.Errorf("读取 HTML 文件失败: %w", err)
	}
	if st.IsDir() {
		return errors.New("指定的 HTML 路径不能是目录，请提供单个 .html 文件")
	}
	if st.Size() > protocol.MaxCustomHTMLBytes {
		return fmt.Errorf("HTML 文件超过最大安全限制 (%d KB)", protocol.MaxCustomHTMLBytes/1024)
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	_, err = m.SaveWebPage(WebScopeGlobal, filePath, string(raw))
	return err
}

func (m *Manager) GetWebPage(scope string) (*model.WebHoneypotPage, error) {
	normScope, err := normalizeWebScope(scope)
	if err != nil {
		return nil, err
	}
	var p model.WebHoneypotPage
	qErr := m.store.ReadDB.QueryRow(`
SELECT scope, file_name, html_content, content_sha256, size_bytes, updated_at
FROM web_honeypot_pages WHERE scope = ?`, normScope).Scan(
		&p.Scope, &p.FileName, &p.HTMLContent, &p.ContentSHA256, &p.SizeBytes, &p.UpdatedAt,
	)
	if qErr == nil {
		p.IsDefault = false
		return &p, nil
	}
	if !errors.Is(qErr, sql.ErrNoRows) {
		return nil, qErr
	}

	defHTML := protocol.DefaultAdminLoginHTML
	return &model.WebHoneypotPage{
		Scope:         normScope,
		FileName:      "default-admin-login.html",
		HTMLContent:   defHTML,
		ContentSHA256: crypto.SHA256Hex(defHTML)[:16],
		SizeBytes:     len(defHTML),
		IsDefault:     true,
		UpdatedAt:     time.Now().UTC(),
	}, nil
}

func (m *Manager) ListCustomWebPagesMeta() ([]model.WebHoneypotPage, error) {
	rows, err := m.store.ReadDB.Query(`
SELECT scope, file_name, content_sha256, size_bytes, updated_at
FROM web_honeypot_pages ORDER BY scope ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.WebHoneypotPage, 0)
	for rows.Next() {
		var p model.WebHoneypotPage
		if err := rows.Scan(&p.Scope, &p.FileName, &p.ContentSHA256, &p.SizeBytes, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (m *Manager) SaveWebPage(scope, fileName, rawHTML string) (*model.WebHoneypotPage, error) {
	normScope, err := normalizeWebScope(scope)
	if err != nil {
		return nil, err
	}
	cleanedHTML, err := protocol.ValidateCustomHTML(rawHTML)
	if err != nil {
		return nil, err
	}
	safeName := protocol.SanitizeHTMLFileName(fileName)
	sum := crypto.SHA256Hex(cleanedHTML)[:16]
	now := time.Now().UTC()

	m.store.WriteMu.Lock()
	_, err = m.store.WriteDB.Exec(`
INSERT INTO web_honeypot_pages(scope, file_name, html_content, content_sha256, size_bytes, updated_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(scope) DO UPDATE SET
    file_name=excluded.file_name,
    html_content=excluded.html_content,
    content_sha256=excluded.content_sha256,
    size_bytes=excluded.size_bytes,
    updated_at=excluded.updated_at`,
		normScope, safeName, cleanedHTML, sum, len(cleanedHTML), now)
	m.store.WriteMu.Unlock()
	if err != nil {
		return nil, err
	}

	m.reloadWebPagesMemoryCache()
	return &model.WebHoneypotPage{
		Scope:         normScope,
		FileName:      safeName,
		HTMLContent:   cleanedHTML,
		ContentSHA256: sum,
		SizeBytes:     len(cleanedHTML),
		IsDefault:     false,
		UpdatedAt:     now,
	}, nil
}

func (m *Manager) DeleteWebPage(scope string) error {
	normScope, err := normalizeWebScope(scope)
	if err != nil {
		return err
	}
	m.store.WriteMu.Lock()
	_, err = m.store.WriteDB.Exec(`DELETE FROM web_honeypot_pages WHERE scope = ?`, normScope)
	m.store.WriteMu.Unlock()
	if err != nil {
		return err
	}
	m.reloadWebPagesMemoryCache()
	return nil
}

// ReplaceSyncedWebPagesFromServer runs on Probe when Server pushes updated custom HTML pages over 50006.
// Every page is independently re-validated on the Probe before persisting or serving (Zero-Trust defense).
func (m *Manager) ReplaceSyncedWebPagesFromServer(pages []model.WebHoneypotPage) error {
	type validPage struct {
		scope   string
		name    string
		content string
		sha     string
	}
	validated := make([]validPage, 0, len(pages))
	for _, p := range pages {
		normScope, sErr := normalizeWebScope(p.Scope)
		if sErr != nil {
			continue
		}
		cleaned, vErr := protocol.ValidateCustomHTML(p.HTMLContent)
		if vErr != nil {
			return fmt.Errorf("probe rejected unsafe web page (%s): %w", normScope, vErr)
		}
		validated = append(validated, validPage{
			scope:   normScope,
			name:    protocol.SanitizeHTMLFileName(p.FileName),
			content: cleaned,
			sha:     crypto.SHA256Hex(cleaned)[:16],
		})
	}

	now := time.Now().UTC()
	m.store.WriteMu.Lock()
	tx, err := m.store.WriteDB.Begin()
	if err != nil {
		m.store.WriteMu.Unlock()
		return err
	}
	if _, err := tx.Exec(`DELETE FROM web_honeypot_pages`); err != nil {
		_ = tx.Rollback()
		m.store.WriteMu.Unlock()
		return err
	}
	for _, vp := range validated {
		if _, err := tx.Exec(`
INSERT INTO web_honeypot_pages(scope, file_name, html_content, content_sha256, size_bytes, updated_at)
VALUES (?, ?, ?, ?, ?, ?)`,
			vp.scope, vp.name, vp.content, vp.sha, len(vp.content), now); err != nil {
			_ = tx.Rollback()
			m.store.WriteMu.Unlock()
			return err
		}
	}
	err = tx.Commit()
	m.store.WriteMu.Unlock()
	if err != nil {
		return err
	}
	m.reloadWebPagesMemoryCache()
	return nil
}

// LoadWebPagesForProbeSync loads the global custom HTML page + any port-specific overrides for probeID,
// returning normalized pages ("global" and "port:<port>") and a deterministic 16-char hash.
func LoadWebPagesForProbeSync(store *storage.Store, probeID string) ([]model.WebHoneypotPage, string) {
	if store == nil {
		return nil, DefaultWebPageHash
	}
	prefix := "listener:" + strings.TrimSpace(probeID) + ":"
	rows, err := store.ReadDB.Query(`
SELECT scope, file_name, html_content, content_sha256, size_bytes, updated_at
FROM web_honeypot_pages
WHERE scope = 'global' OR scope LIKE ?
ORDER BY scope ASC`, prefix+"%")
	if err != nil {
		return nil, DefaultWebPageHash
	}
	defer rows.Close()

	pages := make([]model.WebHoneypotPage, 0)
	for rows.Next() {
		var p model.WebHoneypotPage
		if rows.Scan(&p.Scope, &p.FileName, &p.HTMLContent, &p.ContentSHA256, &p.SizeBytes, &p.UpdatedAt) != nil {
			continue
		}
		if strings.HasPrefix(p.Scope, prefix) {
			portPart := strings.TrimPrefix(p.Scope, prefix)
			p.Scope = "port:" + portPart
		}
		pages = append(pages, p)
	}
	if len(pages) == 0 {
		return []model.WebHoneypotPage{}, DefaultWebPageHash
	}

	type hashItem struct {
		Scope string `json:"s"`
		Name  string `json:"n"`
		SHA   string `json:"h"`
	}
	items := make([]hashItem, 0, len(pages))
	for _, p := range pages {
		items = append(items, hashItem{Scope: p.Scope, Name: p.FileName, SHA: p.ContentSHA256})
	}
	raw, _ := json.Marshal(items)
	return pages, crypto.SHA256Hex(string(raw))[:16]
}
