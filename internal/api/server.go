package api

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/auth"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/listener"
	"nettrap/internal/notify"
	"nettrap/internal/probe"
	"nettrap/internal/profile"
	"nettrap/internal/risk"
	"nettrap/internal/security"
	"nettrap/internal/storage"
	"nettrap/internal/task"
	"nettrap/internal/timeline"
	"nettrap/internal/whitelist"
	"nettrap/internal/ws"
)

type Server struct {
	cfg          *config.Config
	store        *storage.Store
	keyBox       *crypto.KeyBox
	authSvc      *auth.Service
	probeHub     *probe.Hub
	listenerMgr  *listener.Manager
	eventSvc     *event.Service
	detectorEng  *detector.Engine
	whitelistMgr *whitelist.Manager
	alertMgr     *alert.Manager
	notifySvc    *notify.Service
	taskSched    *task.Scheduler
	profileSvc   *profile.Service
	riskEngine   *risk.Engine
	timelineSvc  *timeline.Service
	secChecker   *security.Checker
	wsHub        *ws.Hub
	mux          *http.ServeMux
	forceHTTPS   atomic.Bool
	startedAt    time.Time
}

type Options struct {
	Config       *config.Config
	Store        *storage.Store
	KeyBox       *crypto.KeyBox
	AuthSvc      *auth.Service
	ProbeHub     *probe.Hub
	ListenerMgr  *listener.Manager
	EventSvc     *event.Service
	DetectorEng  *detector.Engine
	WhitelistMgr *whitelist.Manager
	AlertMgr     *alert.Manager
	NotifySvc    *notify.Service
	TaskSched    *task.Scheduler
	ProfileSvc   *profile.Service
	RiskEngine   *risk.Engine
	TimelineSvc  *timeline.Service
	SecChecker   *security.Checker
	WSHub        *ws.Hub
}

func NewServer(opts Options) *Server {
	s := &Server{
		cfg:          opts.Config,
		store:        opts.Store,
		keyBox:       opts.KeyBox,
		authSvc:      opts.AuthSvc,
		probeHub:     opts.ProbeHub,
		listenerMgr:  opts.ListenerMgr,
		eventSvc:     opts.EventSvc,
		detectorEng:  opts.DetectorEng,
		whitelistMgr: opts.WhitelistMgr,
		alertMgr:     opts.AlertMgr,
		notifySvc:    opts.NotifySvc,
		taskSched:    opts.TaskSched,
		profileSvc:   opts.ProfileSvc,
		wsHub:        opts.WSHub,
		riskEngine:   opts.RiskEngine,
		timelineSvc:  opts.TimelineSvc,
		secChecker:   opts.SecChecker,
		mux:          http.NewServeMux(),
		startedAt:    time.Now().UTC(),
	}
	if opts.Config.Server.TLSEnabled {
		s.forceHTTPS.Store(true)
	} else if opts.Store != nil {
		if _, kv, err := opts.Store.GetSettings(); err == nil && kv["web_https_enabled"] == "true" {
			s.forceHTTPS.Store(true)
		}
	}
	s.registerRoutes()
	return s
}

func (s *Server) SetForceHTTPS(enabled bool) {
	s.forceHTTPS.Store(enabled)
	s.cfg.Server.TLSEnabled = enabled
}

func (s *Server) IsForceHTTPS() bool {
	return s.forceHTTPS.Load()
}

func (s *Server) registerRoutes() {
	// Auth & Setup
	s.mux.HandleFunc("GET /api/auth/setup-status", s.handleSetupStatus)
	s.mux.HandleFunc("POST /api/auth/setup", s.handleSetupAdmin)
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.requireAuth(s.handleLogout))
	s.mux.HandleFunc("GET /api/auth/me", s.requireAuth(s.handleMe))
	s.mux.HandleFunc("POST /api/auth/change-password", s.requireAuth(s.handleChangePassword))
	s.mux.HandleFunc("GET /api/auth/sessions", s.requireAuth(s.handleListSessions))
	s.mux.HandleFunc("DELETE /api/auth/sessions/{id}", s.requireAuth(s.handleRevokeSession))

	// System, Settings, Audit & Backup/Restore
	s.mux.HandleFunc("GET /api/system/status", s.requireAuth(s.handleSystemStatus))
	s.mux.HandleFunc("GET /api/system/settings", s.requireAuth(s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/system/settings", s.requireAuth(s.handleUpdateSettings))
	s.mux.HandleFunc("POST /api/system/https", s.requireAuth(s.handleToggleHTTPS))
	s.mux.HandleFunc("GET /api/system/audit", s.requireAuth(s.handleListAuditLogs))
	s.mux.HandleFunc("POST /api/system/backup", s.requireAuth(s.handleCreateBackup))
	s.mux.HandleFunc("GET /api/system/backups", s.requireAuth(s.handleListBackups))
	s.mux.HandleFunc("POST /api/system/restore", s.requireAuth(s.handleRestoreBackup))

	// Probes (50006 Hub)
	s.registerProbeRoutes(s.probeHub)

	// Listeners
	if s.listenerMgr != nil {
		s.registerListenerRoutes(s.listenerMgr, s.probeHub)
	}
	s.registerEventAndWSRoutes(s.eventSvc, s.wsHub)
	s.registerRuleRoutes(s.detectorEng)
	s.registerWhitelistRoutes(s.whitelistMgr)
	s.registerProfileRoutes(s.profileSvc, s.eventSvc, s.alertMgr)
	s.registerRiskAndDashboardRoutes(s.riskEngine, s.profileSvc, s.eventSvc, s.alertMgr, s.probeHub)
	s.registerTimelineRoutes(s.timelineSvc)
	s.registerAlertNotifyAndTaskRoutes(s.alertMgr, s.notifySvc, s.taskSched, s.profileSvc, s.riskEngine, s.timelineSvc)
	s.registerSecurityRoutes(s.secChecker)
	s.registerFrontendSPA()
}

func (s *Server) Handler() http.Handler {
	return s.withSecurityMiddleware(s.mux)
}

func (s *Server) HTTPServer() *http.Server {
	addr := fmt.Sprintf("%s:%d", s.cfg.Server.BindIP, s.cfg.Server.Port)
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}
