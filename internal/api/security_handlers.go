package api

import (
	"net/http"

	"nettrap/internal/security"
)

func (s *Server) registerSecurityRoutes(secChecker *security.Checker) {
	if secChecker == nil {
		return
	}

	s.mux.HandleFunc("GET /api/security/checks", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		rep, err := secChecker.GetLatest(r.Context())
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, rep)
	}))

	s.mux.HandleFunc("POST /api/security/checks/run", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		rep, err := secChecker.Run(r.Context())
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "run_security_check", "security_checks", rep.BatchID, clientIP(r), "success")
		okJSON(w, rep)
	}))

	s.mux.HandleFunc("GET /api/security/checks/history", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		hist, err := secChecker.ListHistory(queryInt(r, "limit", 20))
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, hist)
	}))
}
