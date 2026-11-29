package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"nettrap/internal/event"
	"nettrap/internal/ws"
)

func parseQueryFilter(r *http.Request) event.QueryFilter {
	q := r.URL.Query()
	f := event.QueryFilter{
		Page:            queryInt(r, "page", 1),
		PageSize:        queryInt(r, "page_size", 20),
		SortBy:          q.Get("sort_by"),
		SortOrder:       q.Get("sort_order"),
		ProbeID:         q.Get("probe_id"),
		SourceIP:        q.Get("source_ip"),
		DestinationPort: queryInt(r, "port", 0),
		ServiceName:     q.Get("service"),
		EventType:       q.Get("event_type"),
		EventLevel:      q.Get("event_level"),
		Keyword:         q.Get("keyword"),
		Tag:             q.Get("tag"),
		Status:          q.Get("status"),
	}
	if f.DestinationPort == 0 {
		f.DestinationPort = queryInt(r, "destination_port", 0)
	}
	if st := strings.TrimSpace(q.Get("start_time")); st != "" {
		if t, err := time.Parse(time.RFC3339, st); err == nil {
			f.StartTime = &t
		}
	}
	if et := strings.TrimSpace(q.Get("end_time")); et != "" {
		if t, err := time.Parse(time.RFC3339, et); err == nil {
			f.EndTime = &t
		}
	}
	return f
}

func (s *Server) registerEventAndWSRoutes(evSvc *event.Service, wsHub *ws.Hub) {
	if evSvc != nil {
		s.mux.HandleFunc("GET /api/events", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			f := parseQueryFilter(r)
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

		s.mux.HandleFunc("GET /api/events/aggregate", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			groupBy := r.URL.Query().Get("group_by")
			limit := queryInt(r, "limit", 15)
			f := parseQueryFilter(r)
			buckets, err := evSvc.Aggregate(groupBy, f, limit)
			if err != nil {
				errJSON(w, http.StatusInternalServerError, err.Error())
				return
			}
			okJSON(w, map[string]any{
				"group_by": groupBy,
				"buckets":  buckets,
			})
		}))

		s.mux.HandleFunc("GET /api/events/export", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			format := r.URL.Query().Get("format")
			if format == "" {
				format = "csv"
			}
			f := parseQueryFilter(r)
			data, contentType, err := evSvc.Export(format, f)
			if err != nil {
				errJSON(w, http.StatusInternalServerError, err.Error())
				return
			}
			ext := "json"
			if strings.EqualFold(format, "csv") {
				ext = "csv"
			}
			u := currentUser(r)
			s.store.WriteAuditLog(u.ID, u.Username, "export_events", "events", "导出格式: "+ext, clientIP(r), "success")

			w.Header().Set("Content-Type", contentType)
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"cobweb-events-%s.%s\"", time.Now().Format("20060102-150405"), ext))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		}))

		s.mux.HandleFunc("GET /api/events/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			detail, err := evSvc.GetDetail(r.PathValue("id"))
			if err != nil {
				errJSON(w, http.StatusNotFound, "事件不存在")
				return
			}
			okJSON(w, detail)
		}))
	}

	if wsHub != nil {
		s.mux.HandleFunc("GET /api/ws/events", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			wsHub.ServeWS(ws.TopicEvents, w, r)
		}))
		s.mux.HandleFunc("GET /api/ws/alerts", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			wsHub.ServeWS(ws.TopicAlerts, w, r)
		}))
		s.mux.HandleFunc("GET /api/ws/ip-profiles", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			wsHub.ServeWS(ws.TopicIPProfiles, w, r)
		}))
	}
}
