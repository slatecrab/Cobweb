package api

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"nettrap/internal/listener"
	"nettrap/internal/model"
	"nettrap/internal/probe"
	"nettrap/internal/protocol"
)

func (s *Server) registerListenerRoutes(mgr *listener.Manager, probeHub *probe.Hub) {
	s.mux.HandleFunc("GET /api/listeners", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		probeID := r.URL.Query().Get("probe_id")
		list, err := mgr.ListByProbe(probeID)
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, list)
	}))

	s.mux.HandleFunc("POST /api/listeners", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req model.Listener
		if err := decodeJSON(r, &req); err != nil {
			errJSON(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		if probeHub != nil && (req.ProbeID == "" || req.ProbeID == "local") {
			errJSON(w, http.StatusBadRequest, "请选择该监听器所属的在线探针节点")
			return
		}
		created, err := mgr.Create(req)
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		if probeHub != nil && created.ProbeID != "" && created.ProbeID != "local" {
			_ = probeHub.EnqueueCommand(created.ProbeID, "listener_upsert", map[string]any{
				"name": created.Name, "bind_ip": created.BindIP, "port": created.Port,
				"protocol": created.Protocol, "service_name": created.ServiceName,
				"banner": created.Banner, "simulation_policy": created.SimulationPolicy,
				"enabled": created.Enabled, "auto_start": created.AutoStart,
			})
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "create_listener", "listeners", created.ProbeID+":"+created.Name, clientIP(r), "success")
		okJSON(w, created)
	}))

	s.mux.HandleFunc("PUT /api/listeners/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的监听器 ID")
			return
		}
		before, err := mgr.Get(id)
		if err != nil {
			errJSON(w, http.StatusNotFound, "监听器不存在")
			return
		}
		var req model.Listener
		if err := decodeJSON(r, &req); err != nil {
			errJSON(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		updated, err := mgr.Update(id, req)
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		if probeHub != nil && updated.ProbeID != "" && updated.ProbeID != "local" {
			_ = probeHub.EnqueueCommand(updated.ProbeID, "listener_upsert", map[string]any{
				"old_port": before.Port,
				"name":     updated.Name, "bind_ip": updated.BindIP, "port": updated.Port,
				"protocol": updated.Protocol, "service_name": updated.ServiceName,
				"banner": updated.Banner, "simulation_policy": updated.SimulationPolicy,
				"enabled": updated.Enabled, "auto_start": updated.AutoStart,
			})
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "update_listener", "listeners", updated.ProbeID+":"+updated.Name, clientIP(r), "success")
		okJSON(w, updated)
	}))

	s.mux.HandleFunc("DELETE /api/listeners/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的监听器 ID")
			return
		}
		before, _ := mgr.Get(id)
		if err := mgr.Delete(id); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		if probeHub != nil && before != nil && before.ProbeID != "" && before.ProbeID != "local" {
			_ = probeHub.EnqueueCommand(before.ProbeID, "listener_delete", map[string]any{
				"port": before.Port, "bind_ip": before.BindIP,
			})
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "delete_listener", "listeners", r.PathValue("id"), clientIP(r), "success")
		okJSON(w, map[string]any{"deleted": true})
	}))

	s.mux.HandleFunc("POST /api/listeners/{id}/start", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的监听器 ID")
			return
		}
		item, gErr := mgr.Get(id)
		if gErr != nil {
			errJSON(w, http.StatusNotFound, "监听器不存在")
			return
		}
		if probeHub != nil && item.ProbeID != "" && item.ProbeID != "local" {
			_ = mgr.Start(id)
			_ = probeHub.EnqueueCommand(item.ProbeID, "listener_start", map[string]any{"port": item.Port, "bind_ip": item.BindIP})
			u := currentUser(r)
			s.store.WriteAuditLog(u.ID, u.Username, "start_listener", "listeners", item.ProbeID+":"+item.Name, clientIP(r), "success")
			okJSON(w, item)
			return
		}
		startErr := mgr.Start(id)
		item, _ = mgr.Get(id)
		u := currentUser(r)
		if startErr != nil {
			s.store.WriteAuditLog(u.ID, u.Username, "start_listener", "listeners", startErr.Error(), clientIP(r), "failure")
			writeJSON(w, http.StatusConflict, 409, startErr.Error(), item)
			return
		}
		s.store.WriteAuditLog(u.ID, u.Username, "start_listener", "listeners", item.Name, clientIP(r), "success")
		okJSON(w, item)
	}))

	s.mux.HandleFunc("POST /api/listeners/{id}/stop", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的监听器 ID")
			return
		}
		item, gErr := mgr.Get(id)
		if gErr != nil {
			errJSON(w, http.StatusNotFound, "监听器不存在")
			return
		}
		if probeHub != nil && item.ProbeID != "" && item.ProbeID != "local" {
			_ = probeHub.EnqueueCommand(item.ProbeID, "listener_stop", map[string]any{"port": item.Port, "bind_ip": item.BindIP})
			u := currentUser(r)
			s.store.WriteAuditLog(u.ID, u.Username, "stop_listener", "listeners", item.ProbeID+":"+item.Name, clientIP(r), "success")
			okJSON(w, item)
			return
		}
		if err := mgr.Stop(id); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		item, _ = mgr.Get(id)
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "stop_listener", "listeners", item.Name, clientIP(r), "success")
		okJSON(w, item)
	}))

	s.mux.HandleFunc("POST /api/listeners/{id}/restart", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的监听器 ID")
			return
		}
		item, gErr := mgr.Get(id)
		if gErr != nil {
			errJSON(w, http.StatusNotFound, "监听器不存在")
			return
		}
		if probeHub != nil && item.ProbeID != "" && item.ProbeID != "local" {
			_ = probeHub.EnqueueCommand(item.ProbeID, "listener_restart", map[string]any{"port": item.Port, "bind_ip": item.BindIP})
			u := currentUser(r)
			s.store.WriteAuditLog(u.ID, u.Username, "restart_listener", "listeners", item.ProbeID+":"+item.Name, clientIP(r), "success")
			okJSON(w, item)
			return
		}
		restartErr := mgr.Restart(id)
		item, _ = mgr.Get(id)
		u := currentUser(r)
		if restartErr != nil {
			s.store.WriteAuditLog(u.ID, u.Username, "restart_listener", "listeners", restartErr.Error(), clientIP(r), "failure")
			writeJSON(w, http.StatusConflict, 409, restartErr.Error(), item)
			return
		}
		s.store.WriteAuditLog(u.ID, u.Username, "restart_listener", "listeners", item.Name, clientIP(r), "success")
		okJSON(w, item)
	}))

	s.mux.HandleFunc("GET /api/listeners/certs", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		meta, err := mgr.InspectDefaultCert()
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, meta)
	}))

	s.mux.HandleFunc("POST /api/listeners/certs", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CertPEM string `json:"cert_pem"`
			KeyPEM  string `json:"key_pem"`
		}
		if err := decodeJSON(r, &req); err != nil || req.CertPEM == "" || req.KeyPEM == "" {
			errJSON(w, http.StatusBadRequest, "请提供 PEM 格式证书与私钥")
			return
		}
		meta, err := mgr.UpdateDefaultCert(req.CertPEM, req.KeyPEM)
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "update_cert", "certs", meta.Subject, clientIP(r), "success")
		okJSON(w, meta)
	}))

	// Custom Single-Page HTML Decoy Management (Global & Per-Listener HTTP/HTTPS)
	s.mux.HandleFunc("GET /api/listeners/web-page", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		scope := strings.TrimSpace(r.URL.Query().Get("scope"))
		if scope == "" {
			scope = listener.WebScopeGlobal
		}
		page, err := mgr.GetWebPage(scope)
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		customList, _ := mgr.ListCustomWebPagesMeta()
		okJSON(w, map[string]any{
			"page":          page,
			"max_size_kb":   protocol.MaxCustomHTMLBytes / 1024,
			"custom_scopes": customList,
		})
	}))

	s.mux.HandleFunc("POST /api/listeners/web-page", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var scope, fileName, htmlContent string
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if strings.HasPrefix(ct, "multipart/form-data") {
			r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxCustomHTMLBytes+64*1024)
			if err := r.ParseMultipartForm(protocol.MaxCustomHTMLBytes + 64*1024); err != nil {
				errJSON(w, http.StatusBadRequest, fmt.Sprintf("上传文件过大或格式错误，单个 HTML 页面上限 %d KB", protocol.MaxCustomHTMLBytes/1024))
				return
			}
			scope = strings.TrimSpace(r.FormValue("scope"))
			file, header, err := r.FormFile("file")
			if err != nil {
				errJSON(w, http.StatusBadRequest, "请选择要上传的 .html 页面文件")
				return
			}
			defer file.Close()
			raw, readErr := io.ReadAll(io.LimitReader(file, protocol.MaxCustomHTMLBytes+1024))
			if readErr != nil {
				errJSON(w, http.StatusBadRequest, "读取上传的 HTML 文件失败")
				return
			}
			fileName = header.Filename
			htmlContent = string(raw)
		} else {
			var req struct {
				Scope       string `json:"scope"`
				FileName    string `json:"file_name"`
				HTMLContent string `json:"html_content"`
			}
			if err := decodeJSON(r, &req); err != nil {
				errJSON(w, http.StatusBadRequest, "请求参数格式错误或文件超过上限")
				return
			}
			scope = req.Scope
			fileName = req.FileName
			htmlContent = req.HTMLContent
		}

		if scope == "" {
			scope = listener.WebScopeGlobal
		}
		saved, err := mgr.SaveWebPage(scope, fileName, htmlContent)
		if err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "upload_web_honeypot_html", "web_honeypot_pages",
			fmt.Sprintf("scope=%s file=%s size=%dB sha256=%s", saved.Scope, saved.FileName, saved.SizeBytes, saved.ContentSHA256), clientIP(r), "success")
		okJSON(w, saved)
	}))

	s.mux.HandleFunc("DELETE /api/listeners/web-page", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		scope := strings.TrimSpace(r.URL.Query().Get("scope"))
		if scope == "" {
			scope = listener.WebScopeGlobal
		}
		if err := mgr.DeleteWebPage(scope); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		defPage, _ := mgr.GetWebPage(scope)
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "reset_web_honeypot_html", "web_honeypot_pages", "重置为默认页面 scope="+scope, clientIP(r), "success")
		okJSON(w, map[string]any{
			"reset": true,
			"page":  defPage,
		})
	}))
}
