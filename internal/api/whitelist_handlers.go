package api

import (
	"net/http"
	"strconv"

	"nettrap/internal/model"
	"nettrap/internal/whitelist"
)

func (s *Server) registerWhitelistRoutes(wl *whitelist.Manager) {
	if wl == nil {
		return
	}

	s.mux.HandleFunc("GET /api/whitelist", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		items, err := wl.List()
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, items)
	}))

	s.mux.HandleFunc("POST /api/whitelist", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req model.WhitelistEntry
		if err := decodeJSON(r, &req); err != nil {
			errJSON(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		created, err := wl.Create(req)
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "create_whitelist", "ip_whitelist", created.IPOrCIDR+" ("+created.Mode+")", clientIP(r), "success")
		okJSON(w, created)
	}))

	s.mux.HandleFunc("PUT /api/whitelist/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的白名单 ID")
			return
		}
		var req model.WhitelistEntry
		if err := decodeJSON(r, &req); err != nil {
			errJSON(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		updated, err := wl.Update(id, req)
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "update_whitelist", "ip_whitelist", updated.IPOrCIDR+" ("+updated.Mode+")", clientIP(r), "success")
		okJSON(w, updated)
	}))

	s.mux.HandleFunc("DELETE /api/whitelist/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的白名单 ID")
			return
		}
		if err := wl.Delete(id); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "delete_whitelist", "ip_whitelist", r.PathValue("id"), clientIP(r), "success")
		okJSON(w, map[string]any{"deleted": true})
	}))
}
