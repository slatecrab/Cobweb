package api

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/event"
	"nettrap/internal/profile"
)

func parseRangeWindow(r *http.Request) (time.Time, time.Time) {
	now := time.Now().UTC()
	q := r.URL.Query()
	if st := strings.TrimSpace(q.Get("start_time")); st != "" {
		if sTime, err := time.Parse(time.RFC3339, st); err == nil {
			eTime := now
			if et := strings.TrimSpace(q.Get("end_time")); et != "" {
				if parsedEnd, err2 := time.Parse(time.RFC3339, et); err2 == nil {
					eTime = parsedEnd
				}
			}
			return sTime, eTime
		}
	}
	switch q.Get("range") {
	case "24h":
		return now.Add(-24 * time.Hour), now
	case "7d":
		return now.Add(-7 * 24 * time.Hour), now
	default:
		return now.Add(-30 * 24 * time.Hour), now
	}
}

func (s *Server) registerProfileRoutes(profSvc *profile.Service, evSvc *event.Service, alertMgr *alert.Manager) {
	if profSvc == nil {
		return
	}

	s.mux.HandleFunc("GET /api/ip-profiles", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		f := profile.ListFilter{
			Page:      queryInt(r, "page", 1),
			PageSize:  queryInt(r, "page_size", 20),
			ProbeID:   r.URL.Query().Get("probe_id"),
			Keyword:   r.URL.Query().Get("keyword"),
			RiskLevel: r.URL.Query().Get("risk_level"),
			Tag:       r.URL.Query().Get("tag"),
			SortBy:    r.URL.Query().Get("sort_by"),
		}
		items, total, err := profSvc.List(f)
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, map[string]any{
			"items":     items,
			"total":     total,
			"page":      f.Page,
			"page_size": f.PageSize,
		})
	}))

	s.mux.HandleFunc("GET /api/ip-profiles/{ip}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		ip, _ := url.PathUnescape(r.PathValue("ip"))
		prof, err := profSvc.Get(ip)
		if err != nil {
			errJSON(w, http.StatusNotFound, "未找到该 IP 的行为画像")
			return
		}
		start, end := parseRangeWindow(r)
		agg, _ := profSvc.GetWindowAggregation(ip, start, end)

		var alerts any = []any{}
		if alertMgr != nil {
			aList, _, err := alertMgr.List(alert.QueryFilter{SourceIP: ip, Page: 1, PageSize: 20})
			if err == nil {
				alerts = aList
			}
		}
		okJSON(w, map[string]any{
			"profile":     prof,
			"aggregation": agg,
			"alerts":      alerts,
		})
	}))

	s.mux.HandleFunc("GET /api/ip-profiles/{ip}/events", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		ip, _ := url.PathUnescape(r.PathValue("ip"))
		if evSvc == nil {
			okJSON(w, map[string]any{"items": []any{}, "total": 0})
			return
		}
		f := parseQueryFilter(r)
		f.SourceIP = ip
		items, total, err := evSvc.Query(f)
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, map[string]any{
			"items":     items,
			"total":     total,
			"page":      f.Page,
			"page_size": f.PageSize,
		})
	}))

	s.mux.HandleFunc("GET /api/ip-profiles/{ip}/ports", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		ip, _ := url.PathUnescape(r.PathValue("ip"))
		data, err := profSvc.GetPortStatsAndTrend(ip)
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, data)
	}))

	s.mux.HandleFunc("GET /api/ip-profiles/{ip}/services", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		ip, _ := url.PathUnescape(r.PathValue("ip"))
		data, err := profSvc.GetServiceStats(ip)
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, data)
	}))

	s.mux.HandleFunc("POST /api/ip-profiles/{ip}/tags", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		ip, _ := url.PathUnescape(r.PathValue("ip"))
		var req struct {
			Tag    string `json:"tag"`
			Reason string `json:"reason"`
		}
		if err := decodeJSON(r, &req); err != nil {
			errJSON(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		if err := profSvc.AddCustomTag(ip, req.Tag, req.Reason); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "add_ip_tag", "ip_tags", ip+":"+req.Tag, clientIP(r), "success")
		prof, _ := profSvc.Get(ip)
		okJSON(w, prof)
	}))

	s.mux.HandleFunc("DELETE /api/ip-profiles/{ip}/tags/{tag}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		ip, _ := url.PathUnescape(r.PathValue("ip"))
		tag, _ := url.PathUnescape(r.PathValue("tag"))
		if err := profSvc.RemoveTag(ip, tag); err != nil {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		u := currentUser(r)
		s.store.WriteAuditLog(u.ID, u.Username, "remove_ip_tag", "ip_tags", ip+":"+tag, clientIP(r), "success")
		prof, _ := profSvc.Get(ip)
		okJSON(w, prof)
	}))
}
