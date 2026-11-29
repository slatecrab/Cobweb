package api

import (
	"net/http"
	"strconv"

	"nettrap/internal/detector"
	"nettrap/internal/model"
)

func (s *Server) registerRuleRoutes(det *detector.Engine) {
	if det == nil {
		return
	}

	s.mux.HandleFunc("GET /api/rules", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		list, err := det.ListRules()
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, list)
	}))

	s.mux.HandleFunc("POST /api/rules", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req model.DetectionRule
		if err := decodeJSON(r, &req); err != nil {
			errJSON(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		created, err := det.CreateRule(req)
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "create_rule", "detection_rules", created.Name, clientIP(r), "success")
		okJSON(w, created)
	}))

	s.mux.HandleFunc("PUT /api/rules/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的规则 ID")
			return
		}
		var req model.DetectionRule
		if err := decodeJSON(r, &req); err != nil {
			errJSON(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		updated, err := det.UpdateRule(id, req)
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "update_rule", "detection_rules", updated.Name, clientIP(r), "success")
		okJSON(w, updated)
	}))

	s.mux.HandleFunc("DELETE /api/rules/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的规则 ID")
			return
		}
		if err := det.DeleteRule(id); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "delete_rule", "detection_rules", r.PathValue("id"), clientIP(r), "success")
		okJSON(w, map[string]any{"deleted": true})
	}))
}
