package whitelist

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"nettrap/internal/crypto"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

type compiledEntry struct {
	net  *net.IPNet
	mode string
	name string
}

// Manager provides CRUD persistence and lock-free/RWMutex sub-microsecond IP/CIDR matching
// for trusted internal vulnerability scanners, monitoring nodes, and bastion hosts.
type Manager struct {
	store *storage.Store

	mu       sync.RWMutex
	compiled []compiledEntry
}

func NewManager(store *storage.Store) (*Manager, error) {
	m := &Manager{store: store}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

func parseIPOrCIDR(raw string) (normalized string, ipNet *net.IPNet, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil, errors.New("IP 或 CIDR 网段不能为空")
	}
	if strings.Contains(s, "/") {
		_, parsedNet, parseErr := net.ParseCIDR(s)
		if parseErr != nil {
			return "", nil, fmt.Errorf("无效的 CIDR 网段格式: %s", s)
		}
		return parsedNet.String(), parsedNet, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", nil, fmt.Errorf("无效的 IP 地址: %s", s)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String(), &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}, nil
	}
	return ip.String(), &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
}

func normalizeMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return model.WhitelistLogOnly, nil
	}
	if m != model.WhitelistIgnore && m != model.WhitelistLogOnly {
		return "", errors.New("白名单处置模式必须为 ignore (完全忽略) 或 log_only (仅记日志不告警)")
	}
	return m, nil
}

func (m *Manager) Reload() error {
	items, err := m.List()
	if err != nil {
		return err
	}
	next := make([]compiledEntry, 0, len(items))
	for _, it := range items {
		if !it.Enabled {
			continue
		}
		if _, ipNet, pErr := parseIPOrCIDR(it.IPOrCIDR); pErr == nil {
			next = append(next, compiledEntry{
				net:  ipNet,
				mode: it.Mode,
				name: it.Name,
			})
		}
	}
	m.mu.Lock()
	m.compiled = next
	m.mu.Unlock()
	return nil
}

// Match checks whether sourceIP hits any enabled whitelist entry.
// If multiple entries match, "ignore" takes precedence over "log_only".
func (m *Manager) Match(ipStr string) (matched bool, mode string, name string) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false, "", ""
	}
	m.mu.RLock()
	list := m.compiled
	m.mu.RUnlock()

	for _, e := range list {
		if e.net.Contains(ip) {
			if e.mode == model.WhitelistIgnore {
				return true, e.mode, e.name
			}
			matched = true
			mode = e.mode
			name = e.name
		}
	}
	return matched, mode, name
}

func (m *Manager) List() ([]model.WhitelistEntry, error) {
	rows, err := m.store.ReadDB.Query(`
SELECT id, ip_or_cidr, name, mode, enabled, created_at, updated_at
FROM ip_whitelist ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.WhitelistEntry, 0)
	for rows.Next() {
		var w model.WhitelistEntry
		var en int
		if err := rows.Scan(&w.ID, &w.IPOrCIDR, &w.Name, &w.Mode, &en, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, err
		}
		w.Enabled = en == 1
		out = append(out, w)
	}
	return out, rows.Err()
}

func (m *Manager) ListAndHash() ([]model.WhitelistEntry, string) {
	list, err := m.List()
	if err != nil {
		return nil, ""
	}
	raw, _ := json.Marshal(list)
	return list, crypto.SHA256Hex(string(raw))[:16]
}

func (m *Manager) Create(in model.WhitelistEntry) (*model.WhitelistEntry, error) {
	normCIDR, _, err := parseIPOrCIDR(in.IPOrCIDR)
	if err != nil {
		return nil, err
	}
	mode, err := normalizeMode(in.Mode)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "内网可信扫描/运维节点"
	}
	en := 1
	if !in.Enabled {
		en = 0
	}
	now := time.Now().UTC()

	m.store.WriteMu.Lock()
	res, err := m.store.WriteDB.Exec(`
INSERT INTO ip_whitelist(ip_or_cidr, name, mode, enabled, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?)`, normCIDR, name, mode, en, now, now)
	m.store.WriteMu.Unlock()
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("白名单条目 %s 已存在", normCIDR)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	_ = m.Reload()
	return &model.WhitelistEntry{
		ID:        id,
		IPOrCIDR:  normCIDR,
		Name:      name,
		Mode:      mode,
		Enabled:   in.Enabled,
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

func (m *Manager) Update(id int64, in model.WhitelistEntry) (*model.WhitelistEntry, error) {
	normCIDR, _, err := parseIPOrCIDR(in.IPOrCIDR)
	if err != nil {
		return nil, err
	}
	mode, err := normalizeMode(in.Mode)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "内网可信扫描/运维节点"
	}
	en := 0
	if in.Enabled {
		en = 1
	}
	now := time.Now().UTC()

	m.store.WriteMu.Lock()
	res, err := m.store.WriteDB.Exec(`
UPDATE ip_whitelist SET ip_or_cidr=?, name=?, mode=?, enabled=?, updated_at=? WHERE id=?`,
		normCIDR, name, mode, en, now, id)
	m.store.WriteMu.Unlock()
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, errors.New("白名单条目不存在")
	}
	_ = m.Reload()
	return &model.WhitelistEntry{
		ID:        id,
		IPOrCIDR:  normCIDR,
		Name:      name,
		Mode:      mode,
		Enabled:   in.Enabled,
		UpdatedAt: now,
	}, nil
}

func (m *Manager) Delete(id int64) error {
	m.store.WriteMu.Lock()
	_, err := m.store.WriteDB.Exec(`DELETE FROM ip_whitelist WHERE id = ?`, id)
	m.store.WriteMu.Unlock()
	if err == nil {
		_ = m.Reload()
	}
	return err
}

func (m *Manager) ReplaceAllFromServer(entries []model.WhitelistEntry) error {
	m.store.WriteMu.Lock()
	tx, err := m.store.WriteDB.Begin()
	if err != nil {
		m.store.WriteMu.Unlock()
		return err
	}
	if _, err := tx.Exec(`DELETE FROM ip_whitelist`); err != nil {
		_ = tx.Rollback()
		m.store.WriteMu.Unlock()
		return err
	}
	now := time.Now().UTC()
	for _, e := range entries {
		en := 0
		if e.Enabled {
			en = 1
		}
		_, _ = tx.Exec(`
INSERT OR IGNORE INTO ip_whitelist(id, ip_or_cidr, name, mode, enabled, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`, e.ID, e.IPOrCIDR, e.Name, e.Mode, en, now, now)
	}
	err = tx.Commit()
	m.store.WriteMu.Unlock()
	if err != nil {
		return err
	}
	return m.Reload()
}
