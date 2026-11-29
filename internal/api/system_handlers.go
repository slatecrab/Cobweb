package api

import (
	"fmt"
	"net/http"
	"runtime"
	"time"

	"nettrap/internal/config"
	"nettrap/internal/version"
)

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	health, err := s.store.CheckHealth(r.Context())
	if err != nil {
		errJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	activeConns := int64(0)
	runningListeners := 0
	totalListeners := 0
	if s.listenerMgr != nil {
		totalListeners, runningListeners, activeConns = s.listenerMgr.SummaryStats()
	}
	totalProbes := 0
	onlineProbes := 0
	if s.probeHub != nil {
		if ps, err := s.probeHub.ListProbes(); err == nil {
			totalProbes = len(ps)
			for _, p := range ps {
				if p.Status == "online" {
					onlineProbes++
				}
			}
		}
	}

	tlsPin := ""
	if s.probeHub != nil {
		tlsPin = s.probeHub.TLSFingerprint()
	}

	okJSON(w, map[string]any{
		"version":           version.Get(),
		"uptime_seconds":    int64(time.Since(s.startedAt).Seconds()),
		"started_at":        s.startedAt,
		"server_bind":       s.cfg.Server.BindIP,
		"server_port":       s.cfg.Server.Port,
		"web_https_enabled": s.IsForceHTTPS(),
		"probe_hub_bind":    s.cfg.ProbeHub.BindIP,
		"probe_hub_port":    s.cfg.ProbeHub.Port,
		"probe_hub_tls":     s.cfg.ProbeHub.TLSEnabled,
		"tls_fingerprint":   tlsPin,
		"total_probes":      totalProbes,
		"online_probes":     onlineProbes,
		"goroutines":        runtime.NumGoroutine(),
		"memory_alloc_mb":   float64(mem.Alloc) / (1024 * 1024),
		"database":          health,
		"total_listeners":   totalListeners,
		"running_listeners": runningListeners,
		"active_conns":      activeConns,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	list, kv, err := s.store.GetSettings()
	if err != nil {
		errJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Never expose raw probe_hub_master_token in general settings dump
	delete(kv, "probe_hub_master_token")
	tlsPin := ""
	if s.probeHub != nil {
		tlsPin = s.probeHub.TLSFingerprint()
	}
	okJSON(w, map[string]any{
		"items":             list,
		"values":            kv,
		"bind_ip":           s.cfg.Server.BindIP,
		"port":              s.cfg.Server.Port,
		"web_https_enabled": s.IsForceHTTPS(),
		"probe_hub_tls":     s.cfg.ProbeHub.TLSEnabled,
		"tls_fingerprint":   tlsPin,
		"config_file":       s.cfg.ConfigFile,
	})
}

func (s *Server) handleToggleHTTPS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		errJSON(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	s.SetForceHTTPS(req.Enabled)
	_ = s.store.UpdateSettings(map[string]string{
		"web_https_enabled": fmt.Sprintf("%v", req.Enabled),
	})
	if s.cfg.ConfigFile != "" {
		_ = config.SaveYAML(s.cfg.ConfigFile, s.cfg)
	}
	u := currentUser(r)
	s.store.WriteAuditLog(u.ID, u.Username, "toggle_web_https", "server", fmt.Sprintf("enabled=%v", req.Enabled), clientIP(r), "success")
	okJSON(w, map[string]any{
		"web_https_enabled": req.Enabled,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Settings map[string]string `json:"settings"`
	}
	if err := decodeJSON(r, &req); err != nil || len(req.Settings) == 0 {
		errJSON(w, http.StatusBadRequest, "无效的配置项参数")
		return
	}
	delete(req.Settings, "probe_hub_master_token")
	if v, ok := req.Settings["web_https_enabled"]; ok {
		s.SetForceHTTPS(v == "true")
	}
	if err := s.store.UpdateSettings(req.Settings); err != nil {
		errJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.riskEngine != nil {
		s.riskEngine.ReloadSettings()
	}
	u := currentUser(r)
	s.store.WriteAuditLog(u.ID, u.Username, "update_settings", "system_settings", "修改系统运行与评分/保留期配置", clientIP(r), "success")
	okJSON(w, map[string]any{"updated": true})
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	page := queryInt(r, "page", 1)
	pageSize := queryInt(r, "page_size", 20)
	action := r.URL.Query().Get("action")
	keyword := r.URL.Query().Get("keyword")

	items, total, err := s.store.ListAuditLogs(page, pageSize, action, keyword)
	if err != nil {
		errJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	okJSON(w, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	_ = decodeJSON(r, &req)
	bk, err := s.store.CreateBackup(req.Name)
	if err != nil {
		errJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := currentUser(r)
	s.store.WriteAuditLog(u.ID, u.Username, "db_backup", "database", "创建数据库一致性备份: "+bk.Name, clientIP(r), "success")
	okJSON(w, bk)
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListBackups()
	if err != nil {
		errJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	okJSON(w, list)
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Name == "" {
		errJSON(w, http.StatusBadRequest, "请指定要恢复的备份文件名")
		return
	}
	if err := s.store.RestoreFromBackup(req.Name); err != nil {
		errJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	u := currentUser(r)
	s.store.WriteAuditLog(u.ID, u.Username, "db_restore", "database", "从备份恢复数据库: "+req.Name, clientIP(r), "success")
	okJSON(w, map[string]any{"restored": true, "name": req.Name})
}
