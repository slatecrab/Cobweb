package detector

import (
	"path/filepath"
	"testing"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/event"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

// Verifies Section 6.3 scenario: single IP hits 22, 445, 3389, 1433, 6379, 8080, 8848 within 30s ->
// generates aggregated Multi-Port Scan behavior event + deduplicated Alert while preserving all 7 raw events!
func TestMultiPortScanAggregationRawPreservationAndCustomRule(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "detector.db")

	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	alertMgr := alert.NewManager(store, nil)
	det, err := NewEngine(store, alertMgr)
	if err != nil {
		t.Fatalf("new detector: %v", err)
	}

	// Add a custom rule matching User-Agent "Masscan"
	_, err = det.CreateRule(model.DetectionRule{
		Name:             "Masscan 扫描器特征检测",
		Description:      "识别 User-Agent 包含 Masscan 的探测",
		RuleType:         "custom",
		WindowSeconds:    60,
		Threshold:        1,
		Condition:        map[string]any{"user_agent_contains": "masscan"},
		EventLevel:       model.LevelHigh,
		RiskScore:        20,
		GenerateAlert:    true,
		AggregateEnabled: true,
		CooldownSeconds:  120,
		Enabled:          true,
	})
	if err != nil {
		t.Fatalf("create custom rule: %v", err)
	}

	evSvc := event.NewService(store, nil)
	evSvc.RegisterHook(det.ProcessEvent)
	defer evSvc.Close()

	ports := []struct {
		port int
		svc  string
	}{
		{22, "SSH"}, {445, "SMB"}, {3389, "RDP"}, {1433, "MSSQL"},
		{6379, "Redis"}, {8080, "HTTP-8080"}, {8848, "Nacos"},
	}

	baseTime := time.Now().UTC()
	for i, p := range ports {
		ua := ""
		if p.port == 8080 {
			ua = "masscan/1.3"
		}
		evSvc.Ingest(&model.Event{
			EventType:       model.EventServiceProbe,
			EventLevel:      model.LevelLow,
			SourceIP:        "192.168.50.99",
			SourcePort:      40000 + i,
			DestinationIP:   "192.168.50.10",
			DestinationPort: p.port,
			Protocol:        "TCP",
			ServiceName:     p.svc,
			Timestamp:       baseTime.Add(time.Duration(i) * time.Second),
			SessionID:       "scan-sess",
			UserAgent:       ua,
			RequestSummary:  "Service probe on " + p.svc,
		})
	}
	evSvc.FlushNow()

	// 1. All 7 raw events must be preserved
	rawItems, rawTotal, err := evSvc.Query(event.QueryFilter{SourceIP: "192.168.50.99", Page: 1, PageSize: 20})
	if err != nil || rawTotal != 7 || len(rawItems) != 7 {
		t.Fatalf("expected 7 raw events preserved, got total=%d err=%v", rawTotal, err)
	}

	// 2. Aggregated behavior event must exist and track all 7 events on Multi-Port Scan (without creating 7 duplicate multi-port alerts!)
	alerts, alertTotal, err := alertMgr.List(alert.QueryFilter{SourceIP: "192.168.50.99", Page: 1, PageSize: 20})
	if err != nil || alertTotal < 2 {
		t.Fatalf("expected aggregated multi-port/multi-service + custom alerts, got total=%d err=%v", alertTotal, err)
	}

	foundMultiPort := false
	foundCustom := false
	for _, a := range alerts {
		if a.RuleName == "多端口扫描检测" {
			foundMultiPort = true
			if len(a.Ports) != 7 {
				t.Fatalf("expected all 7 ports aggregated on multi-port alert, got %+v", a.Ports)
			}
			relEvents, err := alertMgr.ListRelatedEvents(a.ID)
			if err != nil || len(relEvents) != 7 {
				t.Fatalf("expected 7 related events linked to alert, got %d err=%v", len(relEvents), err)
			}
		}
		if a.RuleName == "Masscan 扫描器特征检测" {
			foundCustom = true
		}
	}
	if !foundMultiPort || !foundCustom {
		t.Fatalf("missing expected alerts: foundMultiPort=%v foundCustom=%v", foundMultiPort, foundCustom)
	}
}
