package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nettrap/internal/alert"
	"nettrap/internal/config"
	"nettrap/internal/detector"
	"nettrap/internal/event"
	"nettrap/internal/listener"
	"nettrap/internal/logger"
	"nettrap/internal/probe"
	"nettrap/internal/profile"
	"nettrap/internal/risk"
	"nettrap/internal/service"
	"nettrap/internal/storage"
	"nettrap/internal/task"
	"nettrap/internal/version"
	"nettrap/internal/whitelist"
)

func main() {
	service.PrepareServiceWorkingDir()
	subCmd := service.ExtractSubcommand()

	showVersion := flag.Bool("version", false, "显示 Cobweb 蛛网探针版本信息")
	stopFlag := flag.Bool("stop", false, "停止后台运行的 Cobweb 蛛网探针 (等同于 ./二进制 stop)")
	statusFlag := flag.Bool("status", false, "查看后台探针运行状态 (等同于 ./二进制 status)")
	restartFlag := flag.Bool("restart", false, "重启后台探针 (等同于 ./二进制 restart)")
	foreground := flag.Bool("foreground", false, "保持前台运行不转入后台 (容器/systemd/调试用)")
	flag.BoolVar(foreground, "f", false, "保持前台运行简写")
	configPath := flag.String("config", "", "配置文件路径 (留空则自动检测同目录 probe.yaml 或纯命令行运行)")
	serverAddr := flag.String("server", "", "中心 Server 探针通信地址 (如 192.168.1.10:50006)")
	token := flag.String("token", "", "探针认证凭证 (建议配合 -save-config 落盘保存或使用环境变量 COBWEB_PROBE_TOKEN)")
	tlsFlag := flag.Bool("tls", false, "启用 50006 TLS 加密通信")
	tlsPin := flag.String("tls-pin", "", "服务端 50006 证书 SHA-256 指纹 (防中间人劫持，如 sha256:...)")
	tlsSkipVerify := flag.Bool("tls-skip-verify", false, "跳过服务端 TLS 指纹校验 (仅内网测试)")
	probeID := flag.String("id", "", "自定义探针唯一 ID")
	probeName := flag.String("name", "", "探针显示名称 (如 财务网段探针-01)")
	region := flag.String("region", "", "探针所属防区/网段标签 (如 VLAN20)")
	reportIP := flag.String("ip", "", "指定上报的本机内网 IP")
	bindIP := flag.String("bind", "", "蜜罐监听绑定地址 (默认 0.0.0.0)")
	portsSpec := flag.String("ports", "", "自定义监听端口列表，例如: 21:ftp,22:ssh,80:http,445:smb,1433:mssql,1521:oracle,3306:mysql,3389:rdp,5432:postgresql,6379:redis,8848:nacos")
	htmlFile := flag.String("html", "", "自定义本地 HTTP/HTTPS 诱捕单页 HTML 文件路径 (上限 512KB，留空使用内置默认管理员登录页或服务端下发页面)")
	dataDir := flag.String("data-dir", "", "本地 SQLite 日志/告警与证书存储目录")
	saveConfig := flag.Bool("save-config", false, "将当前命令行参数与凭证加密权限(0600)保存至本地 probe.yaml")
	installSvc := flag.Bool("install-service", false, "注册并启动系统后台自启服务 (支持 Windows 2012~2025/Win10/11 与 Linux systemd)")
	uninstallSvc := flag.Bool("uninstall-service", false, "停止并卸载系统服务")
	flag.Parse()

	info := version.Get()
	if *showVersion {
		fmt.Printf("%s-Probe v%s (%s/%s, %s)\n", info.Name, info.Version, info.OS, info.Arch, info.GoVersion)
		os.Exit(0)
	}

	if *uninstallSvc {
		if err := service.UninstallService("NetTrapProbe"); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[OK] NetTrapProbe 服务已卸载")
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
	if handled, code := service.HandleDaemonCommand(action, "cobweb-probe", "Cobweb 蛛网探针"); handled {
		os.Exit(code)
	}

	resolvedCfgPath := strings.TrimSpace(*configPath)
	if resolvedCfgPath == "" {
		if exe, err := os.Executable(); err == nil {
			localCandidate := filepath.Join(filepath.Dir(exe), "probe.yaml")
			if _, statErr := os.Stat(localCandidate); statErr == nil {
				resolvedCfgPath = localCandidate
			}
		}
		if resolvedCfgPath == "" {
			if _, statErr := os.Stat("probe.yaml"); statErr == nil {
				resolvedCfgPath = "probe.yaml"
			}
		}
	}

	cfg, err := config.LoadForRole(resolvedCfgPath, "probe")
	if err != nil {
		fmt.Fprintf(os.Stderr, "加载配置失败: %v\n", err)
		os.Exit(1)
	}

	// Apply CLI flag overrides
	if *dataDir != "" {
		config.ApplyDataDir(cfg, *dataDir)
	}
	if *serverAddr != "" {
		cfg.Probe.ServerAddr = *serverAddr
	}
	if *token != "" {
		cfg.Probe.SharedToken = *token
	}
	if *tlsFlag {
		cfg.Probe.TLSEnabled = true
	}
	if *tlsPin != "" {
		cfg.Probe.TLSEnabled = true
		cfg.Probe.TLSFingerprint = *tlsPin
	}
	if *tlsSkipVerify {
		cfg.Probe.TLSEnabled = true
		cfg.Probe.TLSSkipVerify = true
	}
	if *probeID != "" {
		cfg.Probe.ProbeID = *probeID
	}
	if *probeName != "" {
		cfg.Probe.ProbeName = *probeName
	}
	if *region != "" {
		cfg.Probe.Region = *region
	}
	if *reportIP != "" {
		cfg.Probe.ReportIP = *reportIP
	}
	if *bindIP != "" {
		cfg.Honeypot.DefaultBindIP = *bindIP
	}
	if *portsSpec != "" {
		presets, parseErr := parsePortsFlag(*portsSpec, cfg.Honeypot.DefaultBindIP)
		if parseErr != nil {
			fmt.Fprintf(os.Stderr, "解析 -ports 参数失败: %v\n", parseErr)
			os.Exit(1)
		}
		cfg.Honeypot.Listeners = presets
	}

	if *saveConfig || *installSvc {
		targetSave := resolvedCfgPath
		if targetSave == "" {
			if exe, err := os.Executable(); err == nil {
				targetSave = filepath.Join(filepath.Dir(exe), "probe.yaml")
			} else {
				targetSave = "probe.yaml"
			}
		}
		targetSave, _ = filepath.Abs(targetSave)
		if err := config.SaveYAML(targetSave, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "保存配置文件失败: %v\n", err)
			os.Exit(1)
		}
		resolvedCfgPath = targetSave
		fmt.Printf("[OK] 探针配置已安全写入: %s\n", resolvedCfgPath)
	}

	if *installSvc {
		err := service.InstallService(
			"NetTrapProbe",
			"Cobweb Honeypot Probe Agent",
			"Cobweb 蛛网主动诱捕探针服务",
			[]string{"-config", resolvedCfgPath, "-foreground"},
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[OK] Cobweb 蛛网探针后台自启服务已安装并启动！")
		os.Exit(0)
	}

	// On Linux CLI, print real startup & registration logs and automatically detach into background daemon unless -foreground is set
	if !service.IsDaemonChild() && !service.ShouldStayForeground(*foreground) {
		service.SpawnBackgroundAndWaitReady("cobweb-probe", "Cobweb 蛛网探针")
	}

	runProbe := func(runCtx context.Context) error {
		logOut, notifyReady, cleanupDaemon := service.InitDaemonChildRuntime("cobweb-probe")
		defer cleanupDaemon()

		log := logger.New(cfg.Logging.Level, cfg.Logging.Format, logOut)
		pid, pname, _, rip := probe.ResolveIdentity(cfg)
		cfg.Probe.ProbeID = pid
		cfg.Probe.ProbeName = pname

		log.Info("starting Cobweb 蛛网 Honeypot Probe",
			"version", info.Version,
			"pid", os.Getpid(),
			"probe_id", pid,
			"probe_name", pname,
			"report_ip", rip,
			"server_addr", cfg.Probe.ServerAddr,
			"local_db", cfg.Database.Path,
		)

		store, err := storage.Open(cfg)
		if err != nil {
			log.Error("failed to open probe local sqlite database", "path", cfg.Database.Path, "error", err)
			return err
		}
		defer func() { _ = store.Close() }()

		alertMgr := alert.NewManager(store, nil)
		profileSvc := profile.NewService(store, nil)
		riskEng := risk.NewEngine(store, cfg, nil)
		taskSched := task.NewScheduler(store, cfg, riskEng)
		defer taskSched.Close()

		wlMgr, _ := whitelist.NewManager(store)

		detectorEng, err := detector.NewEngine(store, alertMgr)
		if err != nil {
			log.Error("failed to initialize probe detector engine", "error", err)
			return err
		}
		detectorEng.RegisterBehaviorHook(profileSvc.OnBehavior)
		detectorEng.RegisterBehaviorHook(riskEng.ScoreBehavior)

		eventSvc := event.NewService(store, nil)
		if wlMgr != nil {
			eventSvc.SetWhitelistMatcher(wlMgr.Match)
		}
		eventSvc.RegisterHook(profileSvc.OnEvent)
		eventSvc.RegisterHook(riskEng.ScoreEvent)
		eventSvc.RegisterHook(detectorEng.ProcessEvent)
		defer eventSvc.Close()

		listenerMgr := listener.NewManager(store, cfg, eventSvc.Ingest)
		listenerMgr.SetProbeIdentity(pid, pname, rip)
		if strings.TrimSpace(*htmlFile) != "" {
			if hErr := listenerMgr.LoadLocalHTMLFile(*htmlFile); hErr != nil {
				log.Error("加载 -html 自定义页面失败", "file", *htmlFile, "error", hErr)
				return hErr
			}
			log.Info("loaded custom HTTP/HTTPS honeypot HTML file", "file", *htmlFile)
		}
		listenerMgr.StartAutoListeners()
		defer listenerMgr.StopAll()

		agent := probe.NewAgent(cfg, store, listenerMgr, eventSvc, alertMgr, detectorEng)
		if wlMgr != nil {
			agent.SetWhitelistManager(wlMgr)
		}
		defer agent.Close()

		// Wait up to 2s for initial registration log so CLI prints connection result before detaching to background
		agent.WaitInitialAttempt(2 * time.Second)
		notifyReady()

		<-runCtx.Done()
		log.Info("shutting down NetTrap Probe gracefully...")
		return nil
	}

	if handled, svcErr := service.RunIfWindowsService("NetTrapProbe", runProbe); handled {
		if svcErr != nil {
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := runProbe(ctx); err != nil {
		os.Exit(1)
	}
}

func parsePortsFlag(spec, bindIP string) ([]config.ListenerPreset, error) {
	if bindIP == "" {
		bindIP = "0.0.0.0"
	}
	items := strings.Split(spec, ",")
	var out []config.ListenerPreset
	for _, raw := range items {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		parts := strings.SplitN(raw, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("格式应为 端口:协议 (如 8080:http)，收到: %s", raw)
		}
		port, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("无效端口号: %s", parts[0])
		}
		proto := strings.ToLower(strings.TrimSpace(parts[1]))
		if proto == "postgres" {
			proto = "postgresql"
		}
		if _, ok := listener.SupportedProtocols[proto]; !ok {
			return nil, fmt.Errorf("不支持的协议 %s (支持 ftp/ssh/http/https/smb/mssql/mysql/postgresql/oracle/rdp/redis/nacos)", proto)
		}
		out = append(out, config.ListenerPreset{
			Name:        fmt.Sprintf("%s-%d 诱捕监听", strings.ToUpper(proto), port),
			BindIP:      bindIP,
			Port:        port,
			Protocol:    proto,
			ServiceName: strings.ToUpper(proto),
			Enabled:     true,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("未指定任何有效端口")
	}
	return out, nil
}
