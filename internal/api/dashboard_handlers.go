package api

import (
	"database/sql"
	"net/http"
	"net/url"
	"strings"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/event"
	"nettrap/internal/model"
	"nettrap/internal/probe"
	"nettrap/internal/profile"
	"nettrap/internal/risk"
)

func (s *Server) registerRiskAndDashboardRoutes(riskEng *risk.Engine, profSvc *profile.Service, evSvc *event.Service, alertMgr *alert.Manager, probeHub *probe.Hub) {
	if riskEng != nil {
		s.mux.HandleFunc("GET /api/ip-profiles/{ip}/risk-history", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			ip, _ := url.PathUnescape(r.PathValue("ip"))
			limit := queryInt(r, "limit", 100)
			hist, err := riskEng.GetHistory(ip, limit)
			if err != nil {
				errJSON(w, http.StatusInternalServerError, err.Error())
				return
			}
			okJSON(w, hist)
		}))

		s.mux.HandleFunc("GET /api/ip-profiles/{ip}/score-detail", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			ip, _ := url.PathUnescape(r.PathValue("ip"))
			detail, err := riskEng.GetScoreDetail(ip)
			if err != nil {
				errJSON(w, http.StatusNotFound, "未找到该 IP 的风险评分详情")
				return
			}
			okJSON(w, detail)
		}))
	}

	// Dashboard endpoints: O(1) materialized counters & hourly_metrics so multi-million row DBs respond in <5ms
	s.mux.HandleFunc("GET /api/dashboard/overview", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		probeID := strings.TrimSpace(r.URL.Query().Get("probe_id"))
		now := time.Now().UTC()
		todayPrefix := now.Format("2006-01-02")

		totalListeners, runningListeners, activeConns := 0, 0, int64(0)
		var listeners any = []any{}
		if s.listenerMgr != nil {
			if lList, err := s.listenerMgr.ListByProbe(probeID); err == nil {
				listeners = lList
				totalListeners = len(lList)
				for _, l := range lList {
					if l.Status == model.ListenerRunning {
						runningListeners++
					}
					activeConns += l.ActiveConnections
				}
			}
		}

		totalProbes, onlineProbes := 0, 0
		var probesList []model.ProbeNode
		if probeHub != nil {
			if ps, err := probeHub.ListProbes(); err == nil {
				probesList = ps
				totalProbes = len(ps)
				for _, p := range ps {
					if p.Status == model.ProbeOnline {
						onlineProbes++
					}
				}
			}
		}

		var totalEvents, todayEvents, totalAlerts, todayAlerts, highAlerts, activeIPs, highRiskIPs int64
		if probeID == "" {
			totalEvents = s.store.GetCounter("events:all")
			totalAlerts = s.store.GetCounter("alerts:all")
			_ = s.store.ReadDB.QueryRow(`SELECT COALESCE(SUM(events_count),0), COALESCE(SUM(alerts_count),0) FROM hourly_metrics WHERE hour_bucket >= ?`, todayPrefix+" 00:00").
				Scan(&todayEvents, &todayAlerts)
			_ = s.store.ReadDB.QueryRow(`SELECT COUNT(1) FROM alerts WHERE alert_level IN ('HIGH', 'CRITICAL') AND alert_status IN ('unhandled', 'processing')`).Scan(&highAlerts)
			_ = s.store.ReadDB.QueryRow(`SELECT COUNT(1) FROM ip_profiles WHERE last_seen >= ?`, now.Add(-24*time.Hour)).Scan(&activeIPs)
			_ = s.store.ReadDB.QueryRow(`SELECT COUNT(1) FROM ip_profiles WHERE risk_level IN ('HIGH', 'CRITICAL')`).Scan(&highRiskIPs)
		} else {
			totalEvents = s.store.GetCounter("events:probe:" + probeID)
			totalAlerts = s.store.GetCounter("alerts:probe:" + probeID)
			_ = s.store.ReadDB.QueryRow(`SELECT COALESCE(SUM(events_count),0), COALESCE(SUM(alerts_count),0) FROM hourly_metrics WHERE probe_id = ? AND hour_bucket >= ?`, probeID, todayPrefix+" 00:00").
				Scan(&todayEvents, &todayAlerts)
			_ = s.store.ReadDB.QueryRow(`SELECT COUNT(1) FROM alerts WHERE probe_id = ? AND alert_level IN ('HIGH', 'CRITICAL') AND alert_status IN ('unhandled', 'processing')`, probeID).Scan(&highAlerts)
			likePat := `%"` + probeID + `"%`
			_ = s.store.ReadDB.QueryRow(`SELECT COUNT(1) FROM ip_profiles WHERE probe_ids_json LIKE ? AND last_seen >= ?`, likePat, now.Add(-24*time.Hour)).Scan(&activeIPs)
			_ = s.store.ReadDB.QueryRow(`SELECT COUNT(1) FROM ip_profiles WHERE probe_ids_json LIKE ? AND risk_level IN ('HIGH', 'CRITICAL')`, likePat).Scan(&highRiskIPs)
		}

		var recentEvents any = []any{}
		if evSvc != nil {
			if evs, _, err := evSvc.Query(event.QueryFilter{ProbeID: probeID, Page: 1, PageSize: 8}); err == nil {
				recentEvents = evs
			}
		}
		var recentAlerts any = []any{}
		if alertMgr != nil {
			if als, _, err := alertMgr.List(alert.QueryFilter{ProbeID: probeID, Page: 1, PageSize: 8}); err == nil {
				recentAlerts = als
			}
		}
		var eventTypeStats any = []any{}
		if evSvc != nil {
			if b, err := evSvc.Aggregate("event_type", event.QueryFilter{ProbeID: probeID}, 10); err == nil {
				eventTypeStats = b
			}
		}

		okJSON(w, map[string]any{
			"probe_id":          probeID,
			"total_probes":      totalProbes,
			"online_probes":     onlineProbes,
			"offline_probes":    totalProbes - onlineProbes,
			"probe_hub_port":    s.cfg.ProbeHub.Port,
			"probes":            probesList,
			"total_listeners":   totalListeners,
			"running_listeners": runningListeners,
			"active_conns":      activeConns,
			"total_events":      totalEvents,
			"today_events":      todayEvents,
			"total_alerts":      totalAlerts,
			"today_alerts":      todayAlerts,
			"high_alerts":       highAlerts,
			"active_ips":        activeIPs,
			"high_risk_ips":     highRiskIPs,
			"event_type_stats":  eventTypeStats,
			"recent_events":     recentEvents,
			"recent_alerts":     recentAlerts,
			"listeners":         listeners,
		})
	}))

	// Fast O(1) trend queries backed by hourly_metrics materialized table
	s.mux.HandleFunc("GET /api/dashboard/trends", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		probeID := strings.TrimSpace(r.URL.Query().Get("probe_id"))
		hours := queryInt(r, "hours", 24)
		if hours <= 0 || hours > 720 {
			hours = 24
		}
		since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour)
		sinceBucket := since.Format("2006-01-02 15:00")

		evMap := make(map[string]int64)
		alMap := make(map[string]int64)

		step := time.Hour
		layout := "2006-01-02 15:00"
		keyExpr := "hour_bucket"
		if hours > 72 {
			step = 24 * time.Hour
			layout = "2006-01-02"
			keyExpr = "substr(hour_bucket, 1, 10)"
		}

		where := "hour_bucket >= ?"
		args := []any{sinceBucket}
		if probeID != "" {
			where += " AND probe_id = ?"
			args = append(args, probeID)
		}
		rows, err := s.store.ReadDB.Query(
			"SELECT "+keyExpr+" AS b, SUM(events_count), SUM(alerts_count) FROM hourly_metrics WHERE "+where+" GROUP BY b",
			args...,
		)
		if err == nil {
			for rows.Next() {
				var b sql.NullString
				var ec, ac int64
				if rows.Scan(&b, &ec, &ac) == nil {
					evMap[b.String] = ec
					alMap[b.String] = ac
				}
			}
			_ = rows.Close()
		}

		series := make([]map[string]any, 0)
		cur := since.Truncate(step)
		end := time.Now().UTC()
		for !cur.After(end) {
			k := cur.Format(layout)
			series = append(series, map[string]any{
				"time":   k,
				"events": evMap[k],
				"alerts": alMap[k],
			})
			cur = cur.Add(step)
		}
		okJSON(w, series)
	}))

	s.mux.HandleFunc("GET /api/dashboard/top-ips", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if evSvc == nil {
			okJSON(w, []any{})
			return
		}
		probeID := r.URL.Query().Get("probe_id")
		buckets, err := evSvc.Aggregate("ip", event.QueryFilter{ProbeID: probeID}, queryInt(r, "limit", 10))
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, buckets)
	}))

	s.mux.HandleFunc("GET /api/dashboard/top-ports", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if evSvc == nil {
			okJSON(w, []any{})
			return
		}
		probeID := r.URL.Query().Get("probe_id")
		buckets, err := evSvc.Aggregate("port", event.QueryFilter{ProbeID: probeID}, queryInt(r, "limit", 12))
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, buckets)
	}))

	s.mux.HandleFunc("GET /api/dashboard/top-services", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if evSvc == nil {
			okJSON(w, []any{})
			return
		}
		probeID := r.URL.Query().Get("probe_id")
		buckets, err := evSvc.Aggregate("service", event.QueryFilter{ProbeID: probeID}, queryInt(r, "limit", 12))
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, buckets)
	}))

	s.mux.HandleFunc("GET /api/dashboard/risk-ranking", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if profSvc == nil {
			okJSON(w, []any{})
			return
		}
		probeID := r.URL.Query().Get("probe_id")
		items, _, err := profSvc.List(profile.ListFilter{
			Page:     1,
			PageSize: queryInt(r, "limit", 10),
			ProbeID:  probeID,
			SortBy:   "risk_score",
		})
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, items)
	}))
}
