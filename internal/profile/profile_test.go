package profile

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/model"
	"nettrap/internal/storage"
)

func TestIPProfileStatsAutoTagsCustomTagsAndAggregation(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "profile.db")

	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	alertMgr := alert.NewManager(store, nil)
	profSvc := NewService(store, nil)
	det, err := detector.NewEngine(store, alertMgr)
	if err != nil {
		t.Fatalf("new detector: %v", err)
	}
	det.RegisterBehaviorHook(profSvc.OnBehavior)

	evSvc := event.NewService(store, nil)
	evSvc.RegisterHook(profSvc.OnEvent)
	evSvc.RegisterHook(det.ProcessEvent)
	defer evSvc.Close()

	now := time.Now().UTC()
	ip := "172.16.88.200"
	samples := []struct {
		port   int
		proto  string
		svc    string
		evType string
		auth   int
		uri    string
	}{
		{22, "SSH", "SSH", model.EventSSHProbe, 2, ""},
		{6379, "REDIS", "Redis", model.EventRedisProbe, 1, ""},
		{445, "SMB", "SMB", model.EventSMBProbe, 0, ""},
		{8080, "HTTP", "HTTP-8080", model.EventWebPathScan, 0, "/.env"},
	}

	for i, sp := range samples {
		evSvc.Ingest(&model.Event{
			EventType:       sp.evType,
			EventLevel:      model.LevelMedium,
			SourceIP:        ip,
			SourcePort:      50000 + i,
			DestinationIP:   "172.16.88.1",
			DestinationPort: sp.port,
			Protocol:        sp.proto,
			ServiceName:     sp.svc,
			Timestamp:       now.Add(time.Duration(i) * time.Second),
			SessionID:       "p-sess",
			RequestURI:      sp.uri,
			AuthAttempts:    sp.auth,
			RequestSummary:  "Probe " + sp.svc,
		})
	}
	evSvc.FlushNow()

	p, err := profSvc.Get(ip)
	if err != nil {
		t.Fatalf("Get profile: %v", err)
	}
	if p.TotalEvents != 4 || p.DistinctPortsCount != 4 || p.DistinctServicesCount != 4 || p.AuthenticationAttemptCount != 3 {
		t.Fatalf("unexpected profile counts: %+v", p)
	}

	expectedTags := []string{"Port Scanner", "Multi-Service", "SSH Probe", "Redis Probe", "SMB Probe", "Web Scanner", "Suspicious"}
	for _, et := range expectedTags {
		if !slices.Contains(p.BehaviorTags, et) {
			t.Fatalf("expected auto tag %q in %+v", et, p.BehaviorTags)
		}
	}

	if err := profSvc.AddCustomTag(ip, "RedTeam-Exercise", "演练攻击机"); err != nil {
		t.Fatalf("AddCustomTag: %v", err)
	}
	p2, _ := profSvc.Get(ip)
	if !slices.Contains(p2.BehaviorTags, "RedTeam-Exercise") {
		t.Fatalf("expected custom tag present, got %+v", p2.BehaviorTags)
	}

	agg, err := profSvc.GetWindowAggregation(ip, now.Add(-24*time.Hour), now.Add(time.Hour))
	if err != nil || agg["total_events"].(int64) != 4 {
		t.Fatalf("window aggregation mismatch: %+v, err=%v", agg, err)
	}
}
