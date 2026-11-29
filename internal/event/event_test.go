package event

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"nettrap/internal/config"
	"nettrap/internal/model"
	"nettrap/internal/storage"
	"nettrap/internal/ws"
)

func TestEventBatchIngestQueryAggregateExportAndWS(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "event.db")

	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	hub := ws.NewHub()
	defer hub.CloseAll()

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeWS(ws.TopicEvents, w, r)
	}))
	defer wsSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer wsConn.Close()

	svc := NewService(store, hub)
	defer svc.Close()

	svc.Ingest(&model.Event{
		EventType:       model.EventWebPathScan,
		EventLevel:      model.LevelHigh,
		SourceIP:        "10.10.20.55",
		SourcePort:      51234,
		DestinationIP:   "10.10.1.10",
		DestinationPort: 8080,
		Protocol:        "HTTP",
		ServiceName:     "HTTP-8080",
		SessionID:       "sess-1",
		RequestMethod:   "GET",
		RequestURI:      "/.env",
		RequestSummary:  "GET /.env",
		Tags:            []string{"web_scan_path"},
	})
	svc.Ingest(&model.Event{
		EventType:       model.EventSSHProbe,
		EventLevel:      model.LevelMedium,
		SourceIP:        "10.10.20.55",
		SourcePort:      51235,
		DestinationIP:   "10.10.1.10",
		DestinationPort: 22,
		Protocol:        "SSH",
		ServiceName:     "SSH",
		SessionID:       "sess-2",
		RequestSummary:  "SSH root login probe",
		Tags:            []string{"ssh_probe"},
	})
	svc.FlushNow()

	// Verify WebSocket received real-time event push
	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, msg, err := wsConn.ReadMessage()
	if err != nil || !strings.Contains(string(msg), "10.10.20.55") {
		t.Fatalf("expected realtime ws message containing 10.10.20.55, got %s, err=%v", string(msg), err)
	}

	// Verify Query & Detail
	items, total, err := svc.Query(QueryFilter{SourceIP: "10.10.20.55", Page: 1, PageSize: 10})
	if err != nil || total != 2 || len(items) != 2 {
		t.Fatalf("expected 2 events queried, got total=%d len=%d err=%v", total, len(items), err)
	}
	detail, err := svc.GetDetail(items[0].EventID)
	if err != nil || detail["event"] == nil {
		t.Fatalf("GetDetail failed: %v", err)
	}

	// Verify Aggregate
	buckets, err := svc.Aggregate("port", QueryFilter{}, 10)
	if err != nil || len(buckets) != 2 {
		t.Fatalf("expected 2 port buckets, got %+v err=%v", buckets, err)
	}

	// Verify CSV & JSON Export
	csvBytes, ct, err := svc.Export("csv", QueryFilter{SourceIP: "10.10.20.55"})
	if err != nil || !strings.Contains(ct, "text/csv") || !strings.Contains(string(csvBytes), "/.env") {
		t.Fatalf("csv export failed: ct=%s err=%v", ct, err)
	}
}
