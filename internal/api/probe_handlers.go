package api

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"nettrap/internal/model"
	"nettrap/internal/probe"
)

func suggestServerHubAddr(r *http.Request, hubPort int) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil && h != "" {
		host = h
	}
	if host == "" || host == "localhost" || host == "127.0.0.1" {
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
					if ip4 := ipnet.IP.To4(); ip4 != nil {
						host = ip4.String()
						break
					}
				}
			}
		}
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return fmt.Sprintf("%s:%d", host, hubPort)
}

func (s *Server) registerProbeRoutes(hub *probe.Hub) {
	s.mux.HandleFunc("GET /api/probes", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if hub == nil {
			okJSON(w, map[string]any{
				"items":          []any{},
				"total_probes":   0,
				"online_probes":  0,
				"offline_probes": 0,
				"probe_hub_port": s.cfg.ProbeHub.Port,
			})
			return
		}
		items, err := hub.ListProbes()
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		online := 0
		totalRunningListeners := 0
		for _, p := range items {
			if p.Status == model.ProbeOnline {
				online++
				totalRunningListeners += p.RunningListeners
			}
		}
		okJSON(w, map[string]any{
			"items":                   items,
			"total_probes":            len(items),
			"online_probes":           online,
			"offline_probes":          len(items) - online,
			"total_running_listeners": totalRunningListeners,
			"probe_hub_bind":          s.cfg.ProbeHub.BindIP,
			"probe_hub_port":          s.cfg.ProbeHub.Port,
			"probe_hub_tls":           s.cfg.ProbeHub.TLSEnabled,
			"tls_fingerprint":         hub.TLSFingerprint(),
		})
	}))

	// Probe deployment wizard metadata: available OS/Arch binaries, default server_addr:50006, TLS pin, default listener presets & issued tokens
	s.mux.HandleFunc("GET /api/probes/deploy-options", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if hub == nil {
			errJSON(w, http.StatusBadRequest, "探针中心未启用")
			return
		}
		tokens, _ := hub.ListProbeTokens()
		okJSON(w, map[string]any{
			"suggested_server_addr": suggestServerHubAddr(r, s.cfg.ProbeHub.Port),
			"probe_hub_port":        s.cfg.ProbeHub.Port,
			"probe_hub_tls":         s.cfg.ProbeHub.TLSEnabled,
			"tls_fingerprint":       hub.TLSFingerprint(),
			"binaries":              hub.ListAvailableBinaries(),
			"default_listeners":     probe.DefaultPresetListeners("0.0.0.0"),
			"tokens":                tokens,
		})
	}))

	// Issue a standalone per-probe token for direct CLI startup
	s.mux.HandleFunc("POST /api/probes/tokens", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if hub == nil {
			errJSON(w, http.StatusBadRequest, "探针中心未启用")
			return
		}
		var req struct {
			Name   string `json:"name"`
			Region string `json:"region"`
			OSArch string `json:"os_arch"`
		}
		_ = decodeJSON(r, &req)
		rawToken, info, err := hub.IssueProbeToken(req.Name, req.Region, req.OSArch)
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "issue_probe_token", "probe_tokens", info.Name, clientIP(r), "success")
		okJSON(w, map[string]any{
			"token": rawToken,
			"info":  info,
		})
	}))

	s.mux.HandleFunc("DELETE /api/probes/tokens/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if hub == nil {
			errJSON(w, http.StatusBadRequest, "探针中心未启用")
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的凭证 ID")
			return
		}
		if err := hub.RevokeProbeToken(id); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "revoke_probe_token", "probe_tokens", r.PathValue("id"), clientIP(r), "success")
		okJSON(w, map[string]any{"revoked": true})
	}))

	// Build & stream customized probe bundle (.zip for Windows Win10/11/2012~2025, .tar.gz for Linux)
	s.mux.HandleFunc("POST /api/probes/package", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if hub == nil {
			errJSON(w, http.StatusBadRequest, "探针中心未启用")
			return
		}
		var spec probe.PackageSpec
		if err := decodeJSON(r, &spec); err != nil {
			errJSON(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		// Pre-validate binary existence before writing HTTP headers
		if _, _, _, _, err := hub.LocateProbeBinary(spec.Target); err != nil {
			errJSON(w, http.StatusNotFound, err.Error())
			return
		}
		if strings.TrimSpace(spec.ServerAddr) == "" {
			spec.ServerAddr = suggestServerHubAddr(r, s.cfg.ProbeHub.Port)
		}

		ext := "tar.gz"
		ct := "application/gzip"
		if strings.HasPrefix(spec.Target, "windows-") {
			ext = "zip"
			ct = "application/zip"
		}
		dlName := fmt.Sprintf("nettrap-probe-%s.%s", spec.Target, ext)
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, dlName))

		_, _, _, err := hub.BuildProbeArchive(w, spec)
		u := currentUser(r)
		if err == nil {
			s.store.WriteAuditLog(u.ID, u.Username, "download_probe_package", "probes", spec.Target+" -> "+spec.ServerAddr, clientIP(r), "success")
		}
	}))

	// Download standalone probe binary directly for pure CLI launch
	s.mux.HandleFunc("GET /api/probes/binary/{target}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if hub == nil {
			errJSON(w, http.StatusBadRequest, "探针中心未启用")
			return
		}
		target := r.PathValue("target")
		binPath, outName, _, _, err := hub.LocateProbeBinary(target)
		if err != nil {
			errJSON(w, http.StatusNotFound, err.Error())
			return
		}
		f, err := os.Open(binPath)
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer f.Close()
		st, _ := f.Stat()

		dlName := outName
		if !strings.HasSuffix(dlName, ".exe") {
			dlName = "nettrap-probe-" + target
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, dlName))
		if st != nil {
			w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
		}
		http.ServeContent(w, r, dlName, st.ModTime(), f)
	}))

	s.mux.HandleFunc("GET /api/probes/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if hub == nil {
			errJSON(w, http.StatusNotFound, "探针中心未启用")
			return
		}
		id, _ := url.PathUnescape(r.PathValue("id"))
		detail, err := hub.GetProbeDetail(id)
		if err != nil {
			errJSON(w, http.StatusNotFound, err.Error())
			return
		}
		okJSON(w, detail)
	}))

	s.mux.HandleFunc("PUT /api/probes/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if hub == nil {
			errJSON(w, http.StatusBadRequest, "探针中心未启用")
			return
		}
		id, _ := url.PathUnescape(r.PathValue("id"))
		var req struct {
			ProbeName string `json:"probe_name"`
			Region    string `json:"region"`
		}
		if err := decodeJSON(r, &req); err != nil {
			errJSON(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		if err := hub.UpdateProbeMeta(id, req.ProbeName, req.Region); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "update_probe", "probes", id+" -> "+req.ProbeName, clientIP(r), "success")
		okJSON(w, map[string]any{"updated": true})
	}))

	s.mux.HandleFunc("DELETE /api/probes/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if hub == nil {
			errJSON(w, http.StatusBadRequest, "探针中心未启用")
			return
		}
		id, _ := url.PathUnescape(r.PathValue("id"))
		if err := hub.DeleteProbe(id); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "delete_probe", "probes", id, clientIP(r), "success")
		okJSON(w, map[string]any{"deleted": true})
	}))
}
