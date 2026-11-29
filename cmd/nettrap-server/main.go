package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/api"
	"nettrap/internal/auth"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/listener"
	"nettrap/internal/logger"
	"nettrap/internal/notify"
	"nettrap/internal/probe"
	"nettrap/internal/profile"
	"nettrap/internal/risk"
	"nettrap/internal/security"
	"nettrap/internal/service"
	"nettrap/internal/storage"
	"nettrap/internal/task"
	"nettrap/internal/timeline"
	"nettrap/internal/version"
	"nettrap/internal/whitelist"
	"nettrap/internal/ws"
)

func main() {
	service.PrepareServiceWorkingDir()
	subCmd := service.ExtractSubcommand()

	showVersion := flag.Bool("version", false, "显示 Cobweb 蛛网 Server 版本信息")
	stopFlag := flag.Bool("stop", false, "停止后台运行的 Cobweb 蛛网服务端 (等同于 ./二进制 stop)")
	statusFlag := flag.Bool("status", false, "查看后台服务端运行状态 (等同于 ./二进制 status)")
	restartFlag := flag.Bool("restart", false, "重启后台服务端 (等同于 ./二进制 restart)")
	foreground := flag.Bool("foreground", false, "保持前台运行不转入后台 (容器/systemd/调试用)")
	flag.BoolVar(foreground, "f", false, "保持前台运行简写")
	configPath := flag.String("config", "", "配置文件路径 (留空则自动查找同目录 server.yaml)")
	webAddr := flag.String("web", "", "Web 管理控制台监听地址 (如 0.0.0.0:8090)")
	webBind := flag.String("bind", "", "Web 管理控制台绑定 IP (如 0.0.0.0 或内网管理 IP)")
	webPort := flag.Int("port", 0, "Web 管理控制台端口 (默认 8090)")
	enableHTTPS := flag.Bool("https", false, "启用 Web 管理控制台强制 HTTPS")
	hubAddr := flag.String("hub", "", "探针心跳中心监听地址 (如 0.0.0.0:50006)")
	hubBind := flag.String("hub-bind", "", "探针心跳监听绑定 IP (默认 0.0.0.0)")
	hubPort := flag.Int("hub-port", 0, "探针心跳通信端口 (默认 50006)")
	disableHubTLS := flag.Bool("no-hub-tls", false, "关闭 50006 探针端口 TLS 加密 (仅调试用)")
	dataDir := flag.String("data-dir", "", "Server 数据库与备份存储目录")
	binariesDir := flag.String("binaries-dir", "", "供后台一键打包下载的预编译探针二进制目录")
	saveConfig := flag.Bool("save-config", false, "保存当前参数至 server.yaml")
	installSvc := flag.Bool("install-service", false, "安装为系统后台服务 (支持 Windows 2012~2025/Win10/11 与 Linux systemd)")
	uninstallSvc := flag.Bool("uninstall-service", false, "停止并卸载系统服务")
	flag.Parse()

	info := version.Get()
	if *showVersion {
		fmt.Printf("%s-Server v%s (%s/%s, %s)\n", info.Name, info.Version, info.OS, info.Arch, info.GoVersion)
		os.Exit(0)
	}

	if *uninstallSvc {
		if err := service.UninstallService("NetTrapServer"); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[OK] NetTrapServer 服务已卸载")
		os.Exit(0)
	}

	action := subCmd
	if *stopFlag {
		action = "stop"
	} else if *statusFlag {
		action = "status"
	} else if *restartFlag {
		action = "restart"
	}
	if handled, code := service.HandleDaemonCommand(action, "cobweb-server", "Cobweb 蛛网服务端"); handled {
		os.Exit(code)
	}

	resolvedCfgPath := strings.TrimSpace(*configPath)
	if resolvedCfgPath == "" {
		if exe, err := os.Executable(); err == nil {
			localCandidate := filepath.Join(filepath.Dir(exe), "server.yaml")
			if _, statErr := os.Stat(localCandidate); statErr == nil {
				resolvedCfgPath = localCandidate
			}
		}
		if resolvedCfgPath == "" {
			if _, statErr := os.Stat("/etc/nettrap/server.yaml"); statErr == nil {
				resolvedCfgPath = "/etc/nettrap/server.yaml"
			}
		}
	}

	cfg, err := config.LoadForRole(resolvedCfgPath, "server")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load server config: %v\n", err)
		os.Exit(1)
	}
	cfg.Honeypot.SeedDefaultListeners = false

	if *dataDir != "" {
		config.ApplyDataDir(cfg, *dataDir)
	}
	if *webAddr != "" {
		if h, pStr, splitErr := splitHostPortFlag(*webAddr); splitErr == nil {
			if h != "" {
				cfg.Server.BindIP = h
			}
			if pStr > 0 {
				cfg.Server.Port = pStr
			}
		}
	}
	if *webBind != "" {
		cfg.Server.BindIP = *webBind
	}
	if *webPort > 0 {
		cfg.Server.Port = *webPort
	}
	if *hubAddr != "" {
		if h, pStr, splitErr := splitHostPortFlag(*hubAddr); splitErr == nil {
			if h != "" {
				cfg.ProbeHub.BindIP = h
			}
			if pStr > 0 {
				cfg.ProbeHub.Port = pStr
			}
		}
	}
	if *hubBind != "" {
		cfg.ProbeHub.BindIP = *hubBind
	}
	if *hubPort > 0 {
		cfg.ProbeHub.Port = *hubPort
	}
	if *binariesDir != "" {
		cfg.ProbeHub.BinariesDir = *binariesDir
	}
	if *enableHTTPS {
		cfg.Server.TLSEnabled = true
	}
	if *disableHubTLS {
		cfg.ProbeHub.TLSEnabled = false
	}

	if *saveConfig || *installSvc {
		if resolvedCfgPath == "" {
			if exe, err := os.Executable(); err == nil {
				resolvedCfgPath = filepath.Join(filepath.Dir(exe), "server.yaml")
			} else {
				resolvedCfgPath = "server.yaml"
			}
		}
		_ = config.SaveYAML(resolvedCfgPath, cfg)
	}

	if *installSvc {
		absCfg, _ := filepath.Abs(resolvedCfgPath)
		err := service.InstallService(
			"NetTrapServer",
			"Cobweb Security Center Server",
			"Cobweb 蛛网管理控制台与 50006 探针中心服务",
			[]string{"-config", absCfg, "-foreground"},
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[OK] Cobweb 蛛网服务端系统服务已安装并启动！")
		os.Exit(0)
	}

	// On Linux CLI, print real startup logs and automatically detach into background daemon unless -foreground is set
	if !service.IsDaemonChild() && !service.ShouldStayForeground(*foreground) {
		service.SpawnBackgroundAndWaitReady("cobweb-server", "Cobweb 蛛网服务端")
	}

	runServer := func(runCtx context.Context) error {
		logOut, notifyReady, cleanupDaemon := service.InitDaemonChildRuntime("cobweb-server")
		defer cleanupDaemon()

		log := logger.New(cfg.Logging.Level, cfg.Logging.Format, logOut)
		log.Info("starting Cobweb 蛛网 Server",
			"version", info.Version,
			"pid", os.Getpid(),
			"web_bind", fmt.Sprintf("%s:%d", cfg.Server.BindIP, cfg.Server.Port),
			"probe_hub_bind", fmt.Sprintf("%s:%d", cfg.ProbeHub.BindIP, cfg.ProbeHub.Port),
		)

		keyBox, err := crypto.LoadOrCreateKeyBox(cfg.Security.EncryptionKeyFile)
		if err != nil {
			log.Error("failed to initialize master key", "error", err)
			return err
		}

		store, err := storage.Open(cfg)
		if err != nil {
			log.Error("failed to open server sqlite database", "path", cfg.Database.Path, "error", err)
			return err
		}
		defer func() { _ = store.Close() }()

		authSvc := auth.NewService(store, cfg)
		wsHub := ws.NewHub()
		defer wsHub.CloseAll()

		alertMgr := alert.NewManager(store, wsHub)
		timelineSvc := timeline.NewService(store)
		notifySvc := notify.NewService(store, cfg, keyBox)
		defer notifySvc.Close()

		alertMgr.RegisterHook(timelineSvc.RecordAlert)
		alertMgr.RegisterHook(notifySvc.EnqueueAlert)

		profileSvc := profile.NewService(store, wsHub)
		riskEng := risk.NewEngine(store, cfg, wsHub)
		taskSched := task.NewScheduler(store, cfg, riskEng)
		defer taskSched.Close()

		whitelistMgr, err := whitelist.NewManager(store)
		if err != nil {
			log.Error("failed to initialize whitelist manager", "error", err)
			return err
		}

		detectorEng, err := detector.NewEngine(store, alertMgr)
		if err != nil {
			log.Error("failed to initialize detector engine", "error", err)
			return err
		}
		detectorEng.RegisterBehaviorHook(profileSvc.OnBehavior)
		detectorEng.RegisterBehaviorHook(riskEng.ScoreBehavior)

		eventSvc := event.NewService(store, wsHub)
		eventSvc.SetWhitelistMatcher(whitelistMgr.Match)
		eventSvc.RegisterHook(profileSvc.OnEvent)
		eventSvc.RegisterHook(riskEng.ScoreEvent)
		eventSvc.RegisterHook(timelineSvc.RecordEvent)
		defer eventSvc.Close()

		listenerMgr := listener.NewManager(store, cfg, nil)
		listenerMgr.SetServerRemoteOnlyMode()

		probeHub := probe.NewHub(cfg, store, eventSvc, alertMgr, detectorEng)
		probeHub.SetWhitelistManager(whitelistMgr)

		secChecker := security.NewChecker(cfg, store, authSvc, listenerMgr, notifySvc)
		if _, err := secChecker.Run(context.Background()); err != nil {
			log.Warn("startup security check warning", "error", err)
		}

		srv := api.NewServer(api.Options{
			Config:       cfg,
			Store:        store,
			KeyBox:       keyBox,
			AuthSvc:      authSvc,
			ProbeHub:     probeHub,
			ListenerMgr:  listenerMgr,
			EventSvc:     eventSvc,
			DetectorEng:  detectorEng,
			WhitelistMgr: whitelistMgr,
			AlertMgr:     alertMgr,
			NotifySvc:    notifySvc,
			TaskSched:    taskSched,
			ProfileSvc:   profileSvc,
			RiskEngine:   riskEng,
			TimelineSvc:  timelineSvc,
			SecChecker:   secChecker,
			WSHub:        wsHub,
		})

		httpSrv := srv.HTTPServer()
		hubLn, hubBindErr := probeHub.Bind()
		if hubBindErr != nil {
			log.Error("failed to bind probe hub port", "addr", probeHub.Addr(), "error", hubBindErr)
			return hubBindErr
		}
		lc := net.ListenConfig{KeepAlive: 30 * time.Second}
		webLn, webBindErr := lc.Listen(context.Background(), "tcp", httpSrv.Addr)
		if webBindErr != nil {
			_ = hubLn.Close()
			log.Error("failed to bind Web management port", "addr", httpSrv.Addr, "error", webBindErr)
			return webBindErr
		}
		// DualTLSListener accepts both HTTPS and HTTP on the same port (:8090), allowing instant Web HTTPS toggle
		wrappedWebLn := crypto.NewDualTLSListener(webLn, probeHub.TLSConfig())
		log.Info("Cobweb 蛛网 management Web server listening (HTTP/HTTPS dual-stack)",
			"addr", httpSrv.Addr, "force_https", srv.IsForceHTTPS())

		// Both ports bound and startup logs emitted -> release parent terminal into background daemon mode!
		notifyReady()

		errCh := make(chan error, 2)
		go func() {
			if err := probeHub.Serve(hubLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()

		go func() {
			if err := httpSrv.Serve(wrappedWebLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()

		select {
		case <-runCtx.Done():
		case err := <-errCh:
			log.Error("server listener exited with error", "error", err)
			return err
		}

		log.Info("shutting down NetTrap Server gracefully...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = probeHub.Shutdown(shutdownCtx)
		_ = httpSrv.Shutdown(shutdownCtx)
		return nil
	}

	if handled, svcErr := service.RunIfWindowsService("NetTrapServer", runServer); handled {
		if svcErr != nil {
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := runServer(ctx); err != nil {
		os.Exit(1)
	}
}

func splitHostPortFlag(addr string) (string, int, error) {
	h, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return "", 0, err
	}
	return h, port, nil
}
