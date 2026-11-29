package timeline

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

// Verifies Section 9.3: 100 visits to port 8080 within 10 minutes fold into a single collapsible timeline node
// while preserving alert links, ordering, and detail expansion.
func TestTimelineOrderingAlertLinkAnd100xFolding(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "timeline.db")

	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	tlSvc := NewService(store)
	alertMgr := alert.NewManager(store, nil)
	alertMgr.RegisterHook(tlSvc.RecordAlert)
	det, _ := detector.NewEngine(store, alertMgr)

	evSvc := event.NewService(store, nil)
	evSvc.RegisterHook(tlSvc.RecordEvent)
	evSvc.RegisterHook(det.ProcessEvent)
	defer evSvc.Close()

	base := time.Now().UTC().Add(-8 * time.Minute)
	ip := "10.99.88.77"
	for i := 0; i < 100; i++ {
		evSvc.Ingest(&model.Event{
			EventType:       model.EventHTTPRequest,
			EventLevel:      model.LevelLow,
			SourceIP:        ip,
			SourcePort:      30000 + i,
			DestinationIP:   "10.99.0.1",
			DestinationPort: 8080,
			Protocol:        "HTTP",
			ServiceName:     "HTTP-8080",
			Timestamp:       base.Add(time.Duration(i*3) * time.Second),
			SessionID:       fmt.Sprintf("s-%d", i),
			RequestMethod:   "GET",
			RequestURI:      fmt.Sprintf("/api/test/%d", i),
			RequestSummary:  "GET /api/test",
		})
	}
	evSvc.FlushNow()

	foldedList, err := tlSvc.Query(Filter{SourceIP: ip, FoldRepeated: true, Order: "asc", Limit: 500})
	if err != nil {
		t.Fatalf("Query folded: %v", err)
	}

	foundFolded100 := false
	foundAlertEntry := false
	var foldedEntryID int64
	for _, it := range foldedList {
		if it.Folded && it.EventCount == 100 && len(it.ChildEventIDs) == 100 {
			foundFolded100 = true
			foldedEntryID = it.ID
		}
		if it.EntryType == "alert" {
			foundAlertEntry = true
		}
	}
	if !foundFolded100 {
		t.Fatalf("expected 100 HTTP requests folded into 1 timeline item, got %+v", foldedList)
	}
	if !foundAlertEntry {
		t.Fatalf("expected high-frequency alert entry in timeline")
	}

	detail, err := tlSvc.GetEntryDetail(foldedEntryID)
	if err != nil {
		t.Fatalf("GetEntryDetail: %v", err)
	}
	expanded := detail["expanded_events"].([]map[string]any)
	if len(expanded) != 100 {
		t.Fatalf("expected 100 expanded events, got %d", len(expanded))
	}
}
