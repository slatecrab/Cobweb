package risk

import (
	"path/filepath"
	"testing"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/model"
	"nettrap/internal/profile"
	"nettrap/internal/storage"
)

func TestDynamicRiskScoringCapExponentialDecayAndHistory(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "risk.db")
	cfg.Risk.HalfLifeHours = 24

	store, err := storage.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	profSvc := profile.NewService(store, nil)
	riskEng := NewEngine(store, cfg, nil)
	alertMgr := alert.NewManager(store, nil)
	det, _ := detector.NewEngine(store, alertMgr)
	det.RegisterBehaviorHook(profSvc.OnBehavior)
	det.RegisterBehaviorHook(riskEng.ScoreBehavior)

	evSvc := event.NewService(store, nil)
	evSvc.RegisterHook(profSvc.OnEvent)
	evSvc.RegisterHook(riskEng.ScoreEvent)
	evSvc.RegisterHook(det.ProcessEvent)
	defer evSvc.Close()

	t0 := time.Now().UTC().Add(-48 * time.Hour)
	benignIP := "10.0.1.5"
	attackerIP := "10.0.9.99"

	// 1. Single ordinary TCP connection MUST remain LOW risk (score ~ 1, never Critical!)
	evSvc.Ingest(&model.Event{
		EventType: model.EventTCPConnection, EventLevel: model.LevelInfo,
		SourceIP: benignIP, DestinationPort: 80, Protocol: "HTTP", ServiceName: "HTTP", Timestamp: t0, SessionID: "s1",
	})
	evSvc.FlushNow()

	benignProf, err := profSvc.Get(benignIP)
	if err != nil {
		t.Fatalf("get benign profile: %v", err)
	}
	if benignProf.RiskLevel != model.RiskLow || benignProf.CurrentRiskScore > 5 {
		t.Fatalf("single TCP connect must be LOW risk, got score=%.2f level=%s", benignProf.CurrentRiskScore, benignProf.RiskLevel)
	}

	// 2. Multi-service & dangerous Redis commands elevate attackerIP to HIGH/CRITICAL (capped at <= 100)
	services := []struct {
		port int
		svc  string
		tags []string
		lvl  string
	}{
		{22, "SSH", nil, model.LevelMedium},
		{445, "SMB", nil, model.LevelMedium},
		{3389, "RDP", nil, model.LevelMedium},
		{1433, "MSSQL", nil, model.LevelMedium},
		{6379, "Redis", []string{"dangerous_redis_cmd"}, model.LevelCritical},
	}
	for i, sv := range services {
		evSvc.Ingest(&model.Event{
			EventType: model.EventRedisProbe, EventLevel: sv.lvl,
			SourceIP: attackerIP, DestinationPort: sv.port, Protocol: sv.svc, ServiceName: sv.svc,
			Timestamp: t0.Add(time.Duration(i) * time.Second), SessionID: "atk", Tags: sv.tags,
		})
	}
	evSvc.FlushNow()

	atkProfBefore, _ := profSvc.Get(attackerIP)
	if atkProfBefore.CurrentRiskScore < 40 || atkProfBefore.CurrentRiskScore > 100 {
		t.Fatalf("expected attacker HIGH/CRITICAL risk (40..100), got %.2f (%s)", atkProfBefore.CurrentRiskScore, atkProfBefore.RiskLevel)
	}

	// 3. Test Exponential Time Decay: after 48 hours (2 half-lives of 24h), score must decay to ~1/4!
	decayedCount, err := riskEng.RunScheduledDecay(t0.Add(48 * time.Hour))
	if err != nil || decayedCount == 0 {
		t.Fatalf("expected scheduled decay to update IPs, count=%d err=%v", decayedCount, err)
	}
	atkProfAfter, _ := profSvc.Get(attackerIP)
	if atkProfAfter.CurrentRiskScore >= atkProfBefore.CurrentRiskScore*0.35 {
		t.Fatalf("expected ~75%% decay after 2 half-lives, before=%.2f after=%.2f", atkProfBefore.CurrentRiskScore, atkProfAfter.CurrentRiskScore)
	}

	hist, err := riskEng.GetHistory(attackerIP, 50)
	if err != nil || len(hist) < 5 {
		t.Fatalf("expected risk history entries recorded, got len=%d err=%v", len(hist), err)
	}
	detail, err := riskEng.GetScoreDetail(attackerIP)
	if err != nil || detail["score_breakdown"] == nil {
		t.Fatalf("GetScoreDetail failed: %v", err)
	}
}
