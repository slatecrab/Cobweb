package api

import (
	"errors"
	"net/http"
	"time"

	"nettrap/internal/auth"
)

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	inited, err := s.authSvc.IsInitialized()
	if err != nil {
		errJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, kv, _ := s.store.GetSettings()
	sysName := s.cfg.Server.SystemName
	if kv["system_name"] != "" {
		sysName = kv["system_name"]
	}
	okJSON(w, map[string]any{
		"initialized": inited,
		"system_name": sysName,
	})
}

func (s *Server) handleSetupAdmin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		errJSON(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	u, err := s.authSvc.SetupInitialAdmin(req.Username, req.Password, clientIP(r))
	if err != nil {
		if errors.Is(err, auth.ErrAlreadyInitialized) {
			errJSON(w, http.StatusConflict, err.Error())
			return
		}
		errJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	okJSON(w, map[string]any{"user": u})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		errJSON(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	res, err := s.authSvc.Login(req.Username, req.Password, clientIP(r), r.UserAgent())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrNotInitialized):
			errJSON(w, http.StatusPreconditionRequired, err.Error())
		case errors.Is(err, auth.ErrAccountLocked):
			errJSON(w, http.StatusTooManyRequests, err.Error())
		default:
			errJSON(w, http.StatusUnauthorized, err.Error())
		}
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    res.RawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.Server.CookieSecure || r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   s.cfg.Server.SessionTimeoutMinutes * 60,
		Expires:  res.Session.ExpiresAt,
	})

	okJSON(w, map[string]any{
		"user":       res.User,
		"csrf_token": res.CSRFToken,
		"expires_at": res.Session.ExpiresAt,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	rawToken := currentRawToken(r)
	s.authSvc.Logout(rawToken, clientIP(r))
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
	okJSON(w, map[string]any{"logged_out": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	sess := currentSession(r)
	_, kv, _ := s.store.GetSettings()
	okJSON(w, map[string]any{
		"user":        u,
		"csrf_token":  sess.CSRFToken,
		"expires_at":  sess.ExpiresAt,
		"system_name": kv["system_name"],
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		errJSON(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	u := currentUser(r)
	if err := s.authSvc.ChangePassword(u.ID, req.OldPassword, req.NewPassword, currentRawToken(r), clientIP(r)); err != nil {
		errJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	okJSON(w, map[string]any{"changed": true})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	sessions, err := s.authSvc.ListUserSessions(u.ID, currentRawToken(r))
	if err != nil {
		errJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	okJSON(w, sessions)
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	prefix := r.PathValue("id")
	if err := s.authSvc.RevokeSessionPrefix(u.ID, prefix, clientIP(r), u.Username); err != nil {
		errJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	okJSON(w, map[string]any{"revoked": true})
}
