package api

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nettrap/internal/timeline"
)

func parseTimelineFilter(r *http.Request) timeline.Filter {
	q := r.URL.Query()
	fold := true
	if strings.EqualFold(q.Get("fold"), "false") || q.Get("fold") == "0" {
		fold = false
	}
	alertID, _ := strconv.ParseInt(q.Get("alert_id"), 10, 64)
	f := timeline.Filter{
		ProbeID:         q.Get("probe_id"),
		SourceIP:        q.Get("source_ip"),
		AlertID:         alertID,
		EventType:       q.Get("event_type"),
		EventLevel:      q.Get("event_level"),
		DestinationPort: queryInt(r, "port", 0),
		OnlyAlerted:     q.Get("only_alerted") == "true" || q.Get("only_alerted") == "1",
		Order:           q.Get("order"),
		FoldRepeated:    fold,
		Limit:           queryInt(r, "limit", 300),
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

func (s *Server) registerTimelineRoutes(tlSvc *timeline.Service) {
	if tlSvc == nil {
		return
	}

	s.mux.HandleFunc("GET /api/timeline", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		f := parseTimelineFilter(r)
		items, err := tlSvc.Query(f)
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, items)
	}))

	s.mux.HandleFunc("GET /api/timeline/{id}", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "无效的时间线节点 ID")
			return
		}
		detail, err := tlSvc.GetEntryDetail(id)
		if err != nil {
			errJSON(w, http.StatusNotFound, "时间线记录不存在")
			return
		}
		okJSON(w, detail)
	}))

	s.mux.HandleFunc("GET /api/ip-profiles/{ip}/timeline", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		ip, _ := url.PathUnescape(r.PathValue("ip"))
		f := parseTimelineFilter(r)
		f.SourceIP = ip
		items, err := tlSvc.Query(f)
		if err != nil {
			errJSON(w, http.StatusInternalServerError, err.Error())
			return
		}
		okJSON(w, items)
	}))
}
