package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/notify"
	"nettrap/internal/profile"
	"nettrap/internal/risk"
	"nettrap/internal/task"
	"nettrap/internal/timeline"
)

func (s *Server) registerAlertNotifyAndTaskRoutes(alertMgr *alert.Manager, notifySvc *notify.Service, taskSched *task.Scheduler, profSvc *profile.Service, riskEng *risk.Engine, tlSvc *timeline.Service) {
	if alertMgr != nil {
		s.mux.HandleFunc("GET /api/alerts", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			f := alert.QueryFilter{
				Page:        queryInt(r, "page", 1),
				PageSize:    queryInt(r, "page_size", 20),
				ProbeID:     q.Get("probe_id"),
				AlertStatus: q.Get("status"),
				AlertLevel:  q.Get("level"),
				SourceIP:    q.Get("source_ip"),
				EventType:   q.Get("event_type"),
				Keyword:     q.Get("keyword"),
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
			items, total, err := alertMgr.List(f)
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

		s.mux.HandleFunc("GET /api/alerts/aggregate", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			field := r.URL.Query().Get("group_by")
			probeID := r.URL.Query().Get("probe_id")
			data, err := alertMgr.AggregateByField(field, probeID)
			if err != nil {
				errJSON(w, http.StatusInternalServerError, err.Error())
				return
			}
			okJSON(w, data)
		}))

		s.mux.HandleFunc("GET /api/alerts/export", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			f := alert.QueryFilter{
				ProbeID:     q.Get("probe_id"),
				AlertStatus: q.Get("status"),
				AlertLevel:  q.Get("level"),
				SourceIP:    q.Get("source_ip"),
				EventType:   q.Get("event_type"),
				Keyword:     q.Get("keyword"),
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
			csvBytes, err := alertMgr.ExportCSV(f)
			if err != nil {
				errJSON(w, http.StatusInternalServerError, err.Error())
				return
			}
			u := currentUser(r)
			s.store.WriteAuditLog(u.ID, u.Username, "export_alerts", "alerts", "导出告警 CSV 报表", clientIP(r), "success")

			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"cobweb-alerts-%s.csv\"", time.Now().Format("20060102-150405")))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(csvBytes)
		}))

		s.mux.HandleFunc("GET /api/alerts/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
			if err != nil {
				errJSON(w, http.StatusBadRequest, "无效的告警 ID")
				return
			}
			al, err := alertMgr.GetByID(id)
			if err != nil {
				errJSON(w, http.StatusNotFound, "告警不存在")
				return
			}
			events, _ := alertMgr.ListRelatedEvents(id)
			var ipProf any
			if profSvc != nil {
				if p, err := profSvc.Get(al.SourceIP); err == nil {
					ipProf = p
				}
			}
			var scoreDetail any
			if riskEng != nil {
				if sd, err := riskEng.GetScoreDetail(al.SourceIP); err == nil {
					scoreDetail = sd
				}
			}
			var tlItems any = []any{}
			if tlSvc != nil {
				if list, err := tlSvc.Query(timeline.Filter{AlertID: id, FoldRepeated: true, Limit: 100}); err == nil {
					tlItems = list
				}
			}
			okJSON(w, map[string]any{
				"alert":          al,
				"related_events": events,
				"ip_profile":     ipProf,
				"score_detail":   scoreDetail,
				"timeline":       tlItems,
			})
		}))

		s.mux.HandleFunc("PATCH /api/alerts/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
			if err != nil {
				errJSON(w, http.StatusBadRequest, "无效的告警 ID")
				return
			}
			var req struct {
				Status string `json:"status"`
				Notes  string `json:"notes"`
			}
			if err := decodeJSON(r, &req); err != nil {
				errJSON(w, http.StatusBadRequest, "请求参数格式错误")
				return
			}
			u := currentUser(r)
			updated, err := alertMgr.UpdateStatusAndNotes(id, req.Status, req.Notes, u.Username)
			if err != nil {
				errJSON(w, http.StatusBadRequest, err.Error())
				return
			}
			s.store.WriteAuditLog(u.ID, u.Username, "handle_alert", "alerts", updated.Title+" -> "+updated.AlertStatus, clientIP(r), "success")
			okJSON(w, updated)
		}))

		s.mux.HandleFunc("GET /api/alerts/{id}/events", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
			if err != nil {
				errJSON(w, http.StatusBadRequest, "无效的告警 ID")
				return
			}
			events, err := alertMgr.ListRelatedEvents(id)
			if err != nil {
				errJSON(w, http.StatusInternalServerError, err.Error())
				return
			}
			okJSON(w, events)
		}))
	}

	if notifySvc != nil {
		s.mux.HandleFunc("GET /api/notifications/channels", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			list, err := notifySvc.ListChannels()
			if err != nil {
				errJSON(w, http.StatusInternalServerError, err.Error())
				return
			}
			okJSON(w, list)
		}))

		s.mux.HandleFunc("POST /api/notifications/channels", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			var req notify.ChannelInput
			if err := decodeJSON(r, &req); err != nil {
				errJSON(w, http.StatusBadRequest, "请求参数格式错误")
				return
			}
			ch, err := notifySvc.CreateChannel(req)
			if err != nil {
				errJSON(w, http.StatusBadRequest, err.Error())
				return
			}
			u := currentUser(r)
			s.store.WriteAuditLog(u.ID, u.Username, "create_notify_channel", "notification_channels", ch.Name, clientIP(r), "success")
			okJSON(w, ch)
		}))

		s.mux.HandleFunc("PUT /api/notifications/channels/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
			if err != nil {
				errJSON(w, http.StatusBadRequest, "无效的渠道 ID")
				return
			}
			var req notify.ChannelInput
			if err := decodeJSON(r, &req); err != nil {
				errJSON(w, http.StatusBadRequest, "请求参数格式错误")
				return
			}
			ch, err := notifySvc.UpdateChannel(id, req)
			if err != nil {
				errJSON(w, http.StatusBadRequest, err.Error())
				return
			}
			u := currentUser(r)
			s.store.WriteAuditLog(u.ID, u.Username, "update_notify_channel", "notification_channels", ch.Name, clientIP(r), "success")
			okJSON(w, ch)
		}))

		s.mux.HandleFunc("DELETE /api/notifications/channels/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
			if err != nil {
				errJSON(w, http.StatusBadRequest, "无效的渠道 ID")
				return
			}
			if err := notifySvc.DeleteChannel(id); err != nil {
				errJSON(w, http.StatusBadRequest, err.Error())
				return
			}
			u := currentUser(r)
			s.store.WriteAuditLog(u.ID, u.Username, "delete_notify_channel", "notification_channels", r.PathValue("id"), clientIP(r), "success")
			okJSON(w, map[string]any{"deleted": true})
		}))

		s.mux.HandleFunc("POST /api/notifications/test", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ChannelID int64 `json:"channel_id"`
			}
			if err := decodeJSON(r, &req); err != nil || req.ChannelID <= 0 {
				errJSON(w, http.StatusBadRequest, "请提供有效的渠道 ID")
				return
			}
			logItem, err := notifySvc.SendTest(req.ChannelID)
			if err != nil {
				errJSON(w, http.StatusBadRequest, err.Error())
				return
			}
			okJSON(w, logItem)
		}))

		s.mux.HandleFunc("GET /api/notifications/logs", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			page := queryInt(r, "page", 1)
			pageSize := queryInt(r, "page_size", 20)
			status := r.URL.Query().Get("status")
			items, total, err := notifySvc.ListLogs(page, pageSize, status)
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
		}))

		s.mux.HandleFunc("POST /api/notifications/logs/{id}/retry", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
			if err != nil {
				errJSON(w, http.StatusBadRequest, "无效的记录 ID")
				return
			}
			logItem, err := notifySvc.RetryLog(id)
			if err != nil {
				errJSON(w, http.StatusBadRequest, err.Error())
				return
			}
			okJSON(w, logItem)
		}))
	}

	if taskSched != nil {
		s.mux.HandleFunc("POST /api/system/cleanup", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			var req task.CleanupRequest
			if err := decodeJSON(r, &req); err != nil {
				req = task.CleanupRequest{Target: "all", BeforeDays: -1}
			}
			bt, err := taskSched.RunRetentionCleanup(req, true)
			if err != nil {
				errJSON(w, http.StatusInternalServerError, err.Error())
				return
			}
			u := currentUser(r)
			s.store.WriteAuditLog(u.ID, u.Username, "manual_cleanup", "database", "触发数据清理任务: "+req.Target, clientIP(r), "success")
			okJSON(w, bt)
		}))

		s.mux.HandleFunc("GET /api/system/tasks", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			list, err := s.store.ListBackgroundTasks(queryInt(r, "limit", 30))
			if err != nil {
				errJSON(w, http.StatusInternalServerError, err.Error())
				return
			}
			okJSON(w, list)
		}))
	}
}
