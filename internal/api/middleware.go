package api

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"nettrap/internal/model"
)

type ctxKey string

const (
	ctxUserKey     ctxKey = "auth_user"
	ctxSessionKey  ctxKey = "auth_session"
	ctxRawTokenKey ctxKey = "auth_raw_token"
)

func currentUser(r *http.Request) *model.User {
	u, _ := r.Context().Value(ctxUserKey).(*model.User)
	return u
}

func currentSession(r *http.Request) *model.Session {
	s, _ := r.Context().Value(ctxSessionKey).(*model.Session)
	return s
}

func currentRawToken(r *http.Request) string {
	t, _ := r.Context().Value(ctxRawTokenKey).(string)
	return t
}

func extractRawSessionToken(r *http.Request) string {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

func (s *Server) withSecurityMiddleware(next http.Handler) http.Handler {
	var allowedNets []*net.IPNet
	for _, cidr := range s.cfg.Server.AllowedCIDRs {
		if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil {
			allowedNets = append(allowedNets, ipNet)
		} else if ip := net.ParseIP(strings.TrimSpace(cidr)); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			allowedNets = append(allowedNets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("http handler panic recovered", "panic", rec, "path", r.URL.Path)
				errJSON(w, http.StatusInternalServerError, "服务器内部异常")
			}
		}()

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:")

		if len(allowedNets) > 0 {
			ip := net.ParseIP(clientIP(r))
			allowed := false
			if ip != nil && ip.IsLoopback() {
				allowed = true
			}
			for _, n := range allowedNets {
				if ip != nil && n.Contains(ip) {
					allowed = true
					break
				}
			}
			if !allowed {
				errJSON(w, http.StatusForbidden, "当前来源 IP 不在管理端访问允许列表中")
				return
			}
		}

		// When Web Force-HTTPS is enabled via UI or config, automatically redirect plain HTTP to HTTPS on the same port
		if s.IsForceHTTPS() && r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			target := "https://" + r.Host + r.URL.RequestURI()
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			return
		}

		next.ServeHTTP(w, r)
		slog.Debug("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"ip", clientIP(r),
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawToken := extractRawSessionToken(r)
		u, sess, err := s.authSvc.ValidateSession(rawToken)
		if err != nil {
			errJSON(w, http.StatusUnauthorized, "未登录或登录会话已失效")
			return
		}

		// Enforce CSRF token check on mutating requests when authenticated via cookie
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if _, cookieErr := r.Cookie(SessionCookieName); cookieErr == nil {
				csrfHeader := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
				if subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(sess.CSRFToken)) != 1 {
					errJSON(w, http.StatusForbidden, "CSRF 安全令牌校验失败")
					return
				}
			}
		}

		ctx := context.WithValue(r.Context(), ctxUserKey, u)
		ctx = context.WithValue(ctx, ctxSessionKey, sess)
		ctx = context.WithValue(ctx, ctxRawTokenKey, rawToken)
		next(w, r.WithContext(ctx))
	}
}
