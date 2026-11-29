package auth

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

var (
	ErrAlreadyInitialized = errors.New("管理员账户已完成初始化")
	ErrNotInitialized     = errors.New("系统尚未完成首次管理员初始化")
	ErrInvalidCredentials = errors.New("用户名或密码错误")
	ErrAccountLocked      = errors.New("登录失败次数过多，账户已被临时锁定")
	ErrSessionExpired     = errors.New("会话不存在或已过期")
)

type ipFailWindow struct {
	failures    int
	lockedUntil time.Time
}

type Service struct {
	store     *storage.Store
	cfg       *config.Config
	ipMu      sync.Mutex
	ipLimiter map[string]*ipFailWindow
}

func NewService(store *storage.Store, cfg *config.Config) *Service {
	return &Service{
		store:     store,
		cfg:       cfg,
		ipLimiter: make(map[string]*ipFailWindow),
	}
}

func (s *Service) IsInitialized() (bool, error) {
	var cnt int
	if err := s.store.ReadDB.QueryRow(`SELECT COUNT(1) FROM users`).Scan(&cnt); err != nil {
		return false, err
	}
	return cnt > 0, nil
}

func (s *Service) SetupInitialAdmin(username, password, ip string) (*model.User, error) {
	username = strings.TrimSpace(username)
	if len(username) < 3 || len(username) > 32 {
		return nil, errors.New("管理员用户名长度需在 3 到 32 个字符之间")
	}
	if err := crypto.ValidatePasswordStrength(password); err != nil {
		return nil, err
	}
	pwHash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, err
	}

	s.store.WriteMu.Lock()
	tx, err := s.store.WriteDB.Begin()
	if err != nil {
		s.store.WriteMu.Unlock()
		return nil, err
	}

	var cnt int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM users`).Scan(&cnt); err != nil {
		_ = tx.Rollback()
		s.store.WriteMu.Unlock()
		return nil, err
	}
	if cnt > 0 {
		_ = tx.Rollback()
		s.store.WriteMu.Unlock()
		return nil, ErrAlreadyInitialized
	}

	now := time.Now().UTC()
	res, err := tx.Exec(`
INSERT INTO users(username, password_hash, role, is_active, failed_attempts, password_changed_at, created_at, updated_at)
VALUES (?, ?, 'admin', 1, 0, ?, ?, ?)`, username, pwHash, now, now, now)
	if err != nil {
		_ = tx.Rollback()
		s.store.WriteMu.Unlock()
		return nil, err
	}
	uid, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		s.store.WriteMu.Unlock()
		return nil, err
	}
	s.store.WriteMu.Unlock()

	s.store.WriteAuditLog(uid, username, "admin_setup", "users", "首次初始化管理员账户", ip, "success")
	return &model.User{
		ID:                uid,
		Username:          username,
		Role:              "admin",
		IsActive:          true,
		PasswordChangedAt: now,
		CreatedAt:         now,
		UpdatedAt:         now,
	}, nil
}

func (s *Service) checkIPLock(ip string) error {
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	w, ok := s.ipLimiter[ip]
	if !ok {
		return nil
	}
	if !w.lockedUntil.IsZero() && time.Now().UTC().Before(w.lockedUntil) {
		return ErrAccountLocked
	}
	return nil
}

func (s *Service) recordIPFailure(ip string) {
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	w, ok := s.ipLimiter[ip]
	if !ok {
		w = &ipFailWindow{}
		s.ipLimiter[ip] = w
	}
	w.failures++
	if w.failures >= s.cfg.Server.LoginMaxFailures*2 {
		w.lockedUntil = time.Now().UTC().Add(time.Duration(s.cfg.Server.LoginLockoutMinutes) * time.Minute)
	}
}

func (s *Service) clearIPFailure(ip string) {
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	delete(s.ipLimiter, ip)
}

type LoginResult struct {
	User      *model.User    `json:"user"`
	Session   *model.Session `json:"session"`
	RawToken  string         `json:"-"`
	CSRFToken string         `json:"csrf_token"`
}

func (s *Service) Login(username, password, ip, userAgent string) (*LoginResult, error) {
	inited, err := s.IsInitialized()
	if err != nil {
		return nil, err
	}
	if !inited {
		return nil, ErrNotInitialized
	}
	if err := s.checkIPLock(ip); err != nil {
		s.store.WriteAuditLog(0, username, "login", "auth", "来源 IP 登录速率超限锁定", ip, "failure")
		return nil, err
	}

	username = strings.TrimSpace(username)
	var u model.User
	var activeInt int
	var lockedUntil sql.NullTime
	var lastLogin sql.NullTime
	err = s.store.ReadDB.QueryRow(`
SELECT id, username, password_hash, role, is_active, failed_attempts, locked_until, password_changed_at, last_login_at, last_login_ip, created_at, updated_at
FROM users WHERE username = ?`, username).Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.Role, &activeInt, &u.FailedAttempts,
		&lockedUntil, &u.PasswordChangedAt, &lastLogin, &u.LastLoginIP, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		s.recordIPFailure(ip)
		s.store.WriteAuditLog(0, username, "login", "auth", "用户名不存在", ip, "failure")
		return nil, ErrInvalidCredentials
	}
	u.IsActive = activeInt == 1
	if lockedUntil.Valid {
		t := lockedUntil.Time
		u.LockedUntil = &t
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		u.LastLoginAt = &t
	}

	now := time.Now().UTC()
	if !u.IsActive {
		s.store.WriteAuditLog(u.ID, u.Username, "login", "auth", "禁用账户尝试登录", ip, "failure")
		return nil, ErrInvalidCredentials
	}
	if u.LockedUntil != nil && now.Before(*u.LockedUntil) {
		s.store.WriteAuditLog(u.ID, u.Username, "login", "auth", "锁定期间尝试登录", ip, "failure")
		return nil, ErrAccountLocked
	}

	if !crypto.CheckPassword(u.PasswordHash, password) {
		s.recordIPFailure(ip)
		newFails := u.FailedAttempts + 1
		var newLock any = nil
		detail := fmt.Sprintf("密码错误 (累计失败 %d 次)", newFails)
		if newFails >= s.cfg.Server.LoginMaxFailures {
			lt := now.Add(time.Duration(s.cfg.Server.LoginLockoutMinutes) * time.Minute)
			newLock = lt
			detail = fmt.Sprintf("密码连续错误达到上限 %d 次，账户锁定 %d 分钟", newFails, s.cfg.Server.LoginLockoutMinutes)
		}
		s.store.WriteMu.Lock()
		_, _ = s.store.WriteDB.Exec(`UPDATE users SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?`,
			newFails, newLock, now, u.ID)
		s.store.WriteMu.Unlock()
		s.store.WriteAuditLog(u.ID, u.Username, "login", "auth", detail, ip, "failure")
		if newLock != nil {
			return nil, ErrAccountLocked
		}
		return nil, ErrInvalidCredentials
	}

	s.clearIPFailure(ip)
	rawToken, err := crypto.RandomHex(32)
	if err != nil {
		return nil, err
	}
	sessionHash := crypto.SHA256Hex(rawToken)
	csrfToken, err := crypto.RandomHex(24)
	if err != nil {
		return nil, err
	}
	expiresAt := now.Add(time.Duration(s.cfg.Server.SessionTimeoutMinutes) * time.Minute)

	s.store.WriteMu.Lock()
	_, _ = s.store.WriteDB.Exec(`DELETE FROM sessions WHERE expires_at < ?`, now)
	_, err = s.store.WriteDB.Exec(`
INSERT INTO sessions(id, user_id, csrf_token, ip_address, user_agent, expires_at, last_seen_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, sessionHash, u.ID, csrfToken, ip, truncateUA(userAgent), expiresAt, now, now)
	if err == nil {
		_, _ = s.store.WriteDB.Exec(`
UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ?, last_login_ip = ?, updated_at = ? WHERE id = ?`,
			now, ip, now, u.ID)
	}
	s.store.WriteMu.Unlock()
	if err != nil {
		return nil, err
	}

	u.LastLoginAt = &now
	u.LastLoginIP = ip
	u.FailedAttempts = 0
	u.LockedUntil = nil

	s.store.WriteAuditLog(u.ID, u.Username, "login", "auth", "登录成功", ip, "success")
	return &LoginResult{
		User: &u,
		Session: &model.Session{
			ID:         sessionHash[:16],
			UserID:     u.ID,
			Username:   u.Username,
			CSRFToken:  csrfToken,
			IPAddress:  ip,
			UserAgent:  truncateUA(userAgent),
			ExpiresAt:  expiresAt,
			LastSeenAt: now,
			CreatedAt:  now,
			IsCurrent:  true,
		},
		RawToken:  rawToken,
		CSRFToken: csrfToken,
	}, nil
}

func (s *Service) ValidateSession(rawToken string) (*model.User, *model.Session, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, nil, ErrSessionExpired
	}
	sessionHash := crypto.SHA256Hex(rawToken)
	var sess model.Session
	var u model.User
	var activeInt int
	var lastLogin sql.NullTime
	err := s.store.ReadDB.QueryRow(`
SELECT s.id, s.user_id, s.csrf_token, s.ip_address, s.user_agent, s.expires_at, s.last_seen_at, s.created_at,
       u.id, u.username, u.role, u.is_active, u.password_changed_at, u.last_login_at, u.last_login_ip, u.created_at, u.updated_at
FROM sessions s
JOIN users u ON u.id = s.user_id
WHERE s.id = ?`, sessionHash).Scan(
		&sess.ID, &sess.UserID, &sess.CSRFToken, &sess.IPAddress, &sess.UserAgent, &sess.ExpiresAt, &sess.LastSeenAt, &sess.CreatedAt,
		&u.ID, &u.Username, &u.Role, &activeInt, &u.PasswordChangedAt, &lastLogin, &u.LastLoginIP, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, nil, ErrSessionExpired
	}
	u.IsActive = activeInt == 1
	if lastLogin.Valid {
		t := lastLogin.Time
		u.LastLoginAt = &t
	}

	now := time.Now().UTC()
	if !u.IsActive || now.After(sess.ExpiresAt) {
		s.store.WriteMu.Lock()
		_, _ = s.store.WriteDB.Exec(`DELETE FROM sessions WHERE id = ?`, sessionHash)
		s.store.WriteMu.Unlock()
		return nil, nil, ErrSessionExpired
	}

	// Refresh sliding expiration if more than 1 minute elapsed
	if now.Sub(sess.LastSeenAt) > time.Minute {
		newExp := now.Add(time.Duration(s.cfg.Server.SessionTimeoutMinutes) * time.Minute)
		s.store.WriteMu.Lock()
		_, _ = s.store.WriteDB.Exec(`UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id = ?`, now, newExp, sessionHash)
		s.store.WriteMu.Unlock()
		sess.LastSeenAt = now
		sess.ExpiresAt = newExp
	}
	sess.Username = u.Username
	return &u, &sess, nil
}

func (s *Service) Logout(rawToken, ip string) {
	if rawToken == "" {
		return
	}
	u, _, _ := s.ValidateSession(rawToken)
	sessionHash := crypto.SHA256Hex(rawToken)
	s.store.WriteMu.Lock()
	_, _ = s.store.WriteDB.Exec(`DELETE FROM sessions WHERE id = ?`, sessionHash)
	s.store.WriteMu.Unlock()
	if u != nil {
		s.store.WriteAuditLog(u.ID, u.Username, "logout", "auth", "用户主动退出登录", ip, "success")
	}
}

func (s *Service) ChangePassword(userID int64, oldPassword, newPassword, currentRawToken, ip string) error {
	if oldPassword == newPassword {
		return errors.New("新密码不能与旧密码相同")
	}
	if err := crypto.ValidatePasswordStrength(newPassword); err != nil {
		return err
	}

	var username, curHash string
	err := s.store.ReadDB.QueryRow(`SELECT username, password_hash FROM users WHERE id = ?`, userID).Scan(&username, &curHash)
	if err != nil {
		return err
	}
	if !crypto.CheckPassword(curHash, oldPassword) {
		s.store.WriteAuditLog(userID, username, "change_password", "users", "原密码校验失败", ip, "failure")
		return errors.New("当前密码不正确")
	}

	newHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	curSessionHash := crypto.SHA256Hex(currentRawToken)

	s.store.WriteMu.Lock()
	_, err = s.store.WriteDB.Exec(`UPDATE users SET password_hash = ?, password_changed_at = ?, updated_at = ? WHERE id = ?`,
		newHash, now, now, userID)
	if err == nil {
		_, _ = s.store.WriteDB.Exec(`DELETE FROM sessions WHERE user_id = ? AND id != ?`, userID, curSessionHash)
	}
	s.store.WriteMu.Unlock()
	if err != nil {
		return err
	}

	s.store.WriteAuditLog(userID, username, "change_password", "users", "管理员密码修改成功并清理其余会话", ip, "success")
	return nil
}

func (s *Service) ListUserSessions(userID int64, currentRawToken string) ([]model.Session, error) {
	curHash := crypto.SHA256Hex(currentRawToken)
	rows, err := s.store.ReadDB.Query(`
SELECT id, user_id, ip_address, user_agent, expires_at, last_seen_at, created_at
FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_seen_at DESC`, userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]model.Session, 0)
	for rows.Next() {
		var sess model.Session
		var fullHash string
		if err := rows.Scan(&fullHash, &sess.UserID, &sess.IPAddress, &sess.UserAgent, &sess.ExpiresAt, &sess.LastSeenAt, &sess.CreatedAt); err != nil {
			return nil, err
		}
		sess.ID = fullHash[:16]
		sess.IsCurrent = fullHash == curHash
		list = append(list, sess)
	}
	return list, rows.Err()
}

func (s *Service) RevokeSessionPrefix(userID int64, prefix, ip, username string) error {
	if len(prefix) < 8 {
		return errors.New("invalid session id")
	}
	s.store.WriteMu.Lock()
	_, err := s.store.WriteDB.Exec(`DELETE FROM sessions WHERE user_id = ? AND id LIKE ?`, userID, prefix+"%")
	s.store.WriteMu.Unlock()
	if err == nil {
		s.store.WriteAuditLog(userID, username, "revoke_session", "sessions", "注销会话 "+prefix, ip, "success")
	}
	return err
}

func (s *Service) FailedLoginCountLast24h() int64 {
	var cnt int64
	_ = s.store.ReadDB.QueryRow(`SELECT COUNT(1) FROM audit_logs WHERE action = 'login' AND status = 'failure' AND created_at >= ?`,
		time.Now().UTC().Add(-24*time.Hour)).Scan(&cnt)
	return cnt
}

func truncateUA(ua string) string {
	if len(ua) > 256 {
		return ua[:256]
	}
	return ua
}
