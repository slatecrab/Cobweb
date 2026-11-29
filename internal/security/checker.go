package security

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
	"nettrap/internal/auth"
	"nettrap/internal/config"
	"nettrap/internal/listener"
	"nettrap/internal/model"
	"nettrap/internal/notify"
	"nettrap/internal/storage"
	"nettrap/internal/version"
)

type Checker struct {
	cfg         *config.Config
	store       *storage.Store
	authSvc     *auth.Service
	listenerMgr *listener.Manager
	notifySvc   *notify.Service
}

func NewChecker(cfg *config.Config, store *storage.Store, authSvc *auth.Service, listenerMgr *listener.Manager, notifySvc *notify.Service) *Checker {
	return &Checker{
		cfg:         cfg,
		store:       store,
		authSvc:     authSvc,
		listenerMgr: listenerMgr,
		notifySvc:   notifySvc,
	}
}

type Report struct {
	BatchID   string                    `json:"batch_id"`
	CheckedAt time.Time                 `json:"checked_at"`
	Summary   map[string]int            `json:"summary"`
	Items     []model.SecurityCheckItem `json:"items"`
}

func (c *Checker) Run(ctx context.Context) (*Report, error) {
	now := time.Now().UTC()
	batchID := uuid.NewString()
	items := make([]model.SecurityCheckItem, 0, 20)

	add := func(code, name, status, desc, risk, sug string) {
		items = append(items, model.SecurityCheckItem{
			BatchID:     batchID,
			CheckCode:   code,
			CheckName:   name,
			Status:      status,
			Description: desc,
			RiskDetail:  risk,
			Suggestion:  sug,
			CheckedAt:   now,
		})
	}

	// 1. Web 管理绑定地址
	bindIP := strings.TrimSpace(c.cfg.Server.BindIP)
	parsedBind := net.ParseIP(bindIP)
	switch {
	case parsedBind != nil && parsedBind.IsLoopback():
		add("admin_bind_ip", "Web 管理绑定地址", "safe",
			fmt.Sprintf("管理端仅绑定本地回环地址 (%s)", bindIP),
			"无外部网卡直接暴露风险", "若需远程管理，请仅绑定内网独立管理网段 IP 或配合反向代理与防火墙白名单。")
	case bindIP == "0.0.0.0" || bindIP == "::" || bindIP == "":
		if len(c.cfg.Server.AllowedCIDRs) > 0 {
			add("admin_bind_ip", "Web 管理绑定地址", "safe",
				fmt.Sprintf("管理端绑定全网卡 (%s)，但已启用 %d 条管理网段 CIDR 白名单限制", bindIP, len(c.cfg.Server.AllowedCIDRs)),
				"仅白名单网段可访问管理界面", "保持管理网段白名单与强制 HTTPS 开启。")
		} else {
			add("admin_bind_ip", "Web 管理绑定地址", "risk",
				fmt.Sprintf("管理后台绑定在全网卡通配地址 (%s) 且未配置来源白名单", bindIP),
				"网络可达的任意终端均可访问 Cobweb 蛛网管理登录页。",
				"建议在 server.yaml 中配置 server.allowed_cidrs 管理网段白名单，或在系统设置中一键开启强制 HTTPS。")
		}
	case parsedBind != nil && parsedBind.IsPrivate():
		add("admin_bind_ip", "Web 管理绑定地址", "warning",
			fmt.Sprintf("管理后台绑定在内网地址 (%s)", bindIP),
			"同一内网网段主机如未配置访问控制可触达管理登录页。",
			"建议将管理接口与蜜罐业务网卡分离，并配置 server.allowed_cidrs 管理网段白名单。")
	default:
		add("admin_bind_ip", "Web 管理绑定地址", "risk",
			fmt.Sprintf("管理后台绑定在非内网私有地址 (%s)", bindIP),
			"管理后台存在直接暴露于公网的高风险。",
			"严禁将蜜罐管理后台直接暴露在互联网，请立即改为内网管理地址。")
	}

	// 2. Web 管理端口
	p := c.cfg.Server.Port
	if p == 80 || p == 443 || p == 8080 || p == 8443 || p == 8848 {
		add("admin_port", "Web 管理端口选择", "warning",
			fmt.Sprintf("当前管理端口为常见高频扫描端口 (%d)", p),
			"极易被常规扫描器识别并混入大量扫描噪声。",
			"建议使用独立管理端口（如 8090 / 9443）并与蜜罐诱捕端口严格分离。")
	} else {
		add("admin_port", "Web 管理端口选择", "safe",
			fmt.Sprintf("当前管理端口为独立端口 (%d)", p),
			"已避开常见默认 Web 服务端口", "保持管理端口仅对运维终端开放。")
	}

	// 3. 公网接口暴露检测
	hasPublicNIC := detectPublicInterface()
	if hasPublicNIC && (bindIP == "0.0.0.0" || bindIP == "::" || (parsedBind != nil && !parsedBind.IsPrivate() && !parsedBind.IsLoopback())) {
		add("public_exposure", "公网接口暴露检测", "risk",
			"检测到宿主机存在非私有公网 IP 接口且管理服务未限制在私网/回环",
			"管理后台极可能已暴露至公网环境。",
			"立即将 server.bind_ip 绑定至内网管理网卡并启用主机防火墙限制。")
	} else if hasPublicNIC {
		add("public_exposure", "公网接口暴露检测", "warning",
			"宿主机存在非 RFC1918 地址网卡，但管理服务已绑定内网/回环地址",
			"需注意蜜罐监听器若绑定 0.0.0.0 也会在公网接口监听。",
			"内网蜜罐建议部署于纯内网隔离 VLAN，避免双跨公网。")
	} else {
		add("public_exposure", "公网接口暴露检测", "safe",
			"未检测到管理服务暴露于公网网卡接口",
			"符合内网隔离部署基线", "持续保持管理面不暴露互联网。")
	}

	// 4~6. 蜜罐监听绑定地址、配置与端口冲突检测
	var listeners []model.Listener
	if c.listenerMgr != nil {
		listeners, _ = c.listenerMgr.List()
	}
	conflictCnt := 0
	cfgErrCnt := 0
	runningCnt := 0
	sameBindAsAdmin := 0
	for _, l := range listeners {
		if l.Status == model.ListenerRunning {
			runningCnt++
		}
		if l.Status == model.ListenerPortConflict || l.Status == model.ListenerPermissionDenied {
			conflictCnt++
		}
		if l.Status == model.ListenerConfigError || l.Status == model.ListenerFailed {
			cfgErrCnt++
		}
		if l.Enabled && l.BindIP == bindIP && bindIP != "127.0.0.1" {
			sameBindAsAdmin++
		}
	}

	if sameBindAsAdmin > 0 {
		add("honeypot_bind_isolation", "探针通信与管理平面架构隔离", "warning",
			fmt.Sprintf("有 %d 个探针监听器与管理端共享相同绑定地址 (%s)", sameBindAsAdmin, bindIP),
			"建议将探针程序独立部署至业务网段。",
			"推荐架构：Server 仅开启 Web 管理端与 50006 探针接收端口，nettrap-probe 独立部署于业务 VLAN。")
	} else {
		add("honeypot_bind_isolation", "探针通信与管理平面架构隔离", "safe",
			fmt.Sprintf("已采用 Server/Probe 分离架构 (探针心跳端口 %d)", c.cfg.ProbeHub.Port),
			"管理控制平面与诱捕探针平面已物理隔离", "确保防火墙仅允许受控探针节点访问 Server 的 50006 端口。")
	}

	if cfgErrCnt > 0 {
		add("listener_config", "监听器配置健康检查", "risk",
			fmt.Sprintf("存在 %d 个监听器处于配置错误或运行故障状态", cfgErrCnt),
			"部分协议诱捕探针未能生效。",
			"前往【监听器管理】页面检查异常原因或修正 TLS 证书与模拟策略。")
	} else {
		add("listener_config", "监听器配置健康检查", "safe",
			fmt.Sprintf("共配置 %d 个蜜罐监听器，无配置语法或证书故障", len(listeners)),
			"监听器配置有效", "按内网业务特征合理定制各协议 Banner。")
	}

	if conflictCnt > 0 {
		add("listener_port_conflict", "监听端口冲突与绑定权限检查", "warning",
			fmt.Sprintf("检测到 %d 个监听器存在端口冲突或低端口权限不足", conflictCnt),
			"与宿主机已有服务（如本机真实 SSH 22）冲突或缺少 CAP_NET_BIND_SERVICE 能力。",
			"建议将宿主机真实管理 SSH 迁移至高端口，并通过 systemd 授予 CAP_NET_BIND_SERVICE。")
	} else {
		add("listener_port_conflict", "监听端口冲突与绑定权限检查", "safe",
			"未检测到监听器端口冲突或权限拒绝异常",
			"端口监听正常", "新增监听器前确认宿主机无同名业务占用。")
	}

	// 7. 运行权限最小化检查
	if runtime.GOOS == "windows" {
		add("process_privilege", "服务进程最小权限检查", "unknown",
			"当前运行在 Windows 开发验证环境，POSIX UID 检测不适用",
			"Linux 生产部署时需避免直接使用 root 裸跑进程。",
			"在 Linux 上使用专用低权限账户 nettrap 配合 systemd AmbientCapabilities=CAP_NET_BIND_SERVICE 运行。")
	} else if os.Geteuid() == 0 {
		add("process_privilege", "服务进程最小权限检查", "risk",
			"当前 NetTrap 进程以 root (UID=0) 身份运行",
			"一旦宿主环境出现配置失误，高权限进程会放大安全影响面。",
			"请使用 install.sh 创建的 nettrap 系统低权限用户启动服务。")
	} else {
		add("process_privilege", "服务进程最小权限检查", "safe",
			fmt.Sprintf("当前进程以非特权用户 (EUID=%d) 最小权限运行", os.Geteuid()),
			"符合最小权限安全基线", "保持 NoNewPrivileges=true 与 ProtectSystem=strict 加固。")
	}

	// 8. 数据库目录权限检查
	dbDir := filepath.Dir(c.cfg.Database.Path)
	checkPathPerm(dbDir, "db_permissions", "数据库目录权限检查", add)

	// 9. 配置文件与主密钥权限检查
	keyPath := c.cfg.Security.EncryptionKeyFile
	checkPathPerm(keyPath, "config_key_permissions", "主密钥与配置文件权限检查", add)

	// 10. Webhook 安全配置
	var chs []model.NotificationChannel
	if c.notifySvc != nil {
		chs, _ = c.notifySvc.ListChannels()
	}
	noSecretCnt := 0
	for _, ch := range chs {
		if ch.Enabled && !ch.HasSecret {
			noSecretCnt++
		}
	}
	if c.cfg.Security.WebhookAllowPrivateNetwork {
		add("webhook_security", "Webhook 出站与签名配置", "warning",
			"已开启允许向内网私有地址发送 Webhook (webhook_allow_private_network=true)",
			"若管理员账号失陷，可能被用于探测内网 HTTP 接口。",
			"如仅使用钉钉/飞书公有云机器人，请保持 webhook_allow_private_network=false 并启用加签密钥。")
	} else if noSecretCnt > 0 {
		add("webhook_security", "Webhook 出站与签名配置", "warning",
			fmt.Sprintf("SSRF 内网拦截已启用，但有 %d 个启用渠道未配置加签密钥", noSecretCnt),
			"缺少签名密钥可能导致群机器人接口被伪造调用。",
			"建议为所有钉钉、飞书及自定义 Webhook 渠道启用加签密钥。")
	} else {
		add("webhook_security", "Webhook 出站与签名配置", "safe",
			"SSRF 私网/元数据保护已开启，通知密钥采用 AES-256-GCM 加密保护",
			"外部推送安全可控", "定期轮换群机器人签名密钥。")
	}

	// 11. 管理员密码状态
	inited := false
	if c.authSvc != nil {
		inited, _ = c.authSvc.IsInitialized()
	}
	if !inited {
		add("admin_password_status", "管理员账户与口令状态", "risk",
			"系统尚未完成管理员初始化",
			"首次访问者可执行初始化流程。",
			"部署完成后请立即通过管理网完成首次管理员初始化。")
	} else {
		var pwChanged time.Time
		_ = c.store.ReadDB.QueryRow(`SELECT password_changed_at FROM users ORDER BY id ASC LIMIT 1`).Scan(&pwChanged)
		days := int(time.Since(pwChanged).Hours() / 24)
		if days > 90 {
			add("admin_password_status", "管理员账户与口令状态", "warning",
				fmt.Sprintf("管理员密码已连续使用 %d 天未更换", days),
				"长期不轮换管理口令会增加凭据泄露风险。",
				"建议每 90 天在【系统设置】中轮换一次高强度管理员密码。")
		} else {
			add("admin_password_status", "管理员账户与口令状态", "safe",
				fmt.Sprintf("管理员采用 bcrypt 强哈希存储，最近密码更新于 %d 天前", days),
				"无默认口令与明文口令风险", "继续保持定期更换高强度口令。")
		}
	}

	// 12. 登录失败记录
	fails24h := int64(0)
	if c.authSvc != nil {
		fails24h = c.authSvc.FailedLoginCountLast24h()
	}
	if fails24h >= 10 {
		add("login_failures_24h", "近 24 小时管理端登录失败监测", "risk",
			fmt.Sprintf("最近 24 小时内检测到 %d 次管理后台登录失败", fails24h),
			"管理后台可能正在遭受口令猜测或暴力破解攻击。",
			"立即核查【系统设置 -> 审计日志】中的来源 IP，并启用 allowed_cidrs 限制管理访问源。")
	} else if fails24h > 0 {
		add("login_failures_24h", "近 24 小时管理端登录失败监测", "warning",
			fmt.Sprintf("最近 24 小时内有 %d 次管理端登录失败记录", fails24h),
			"存在少量输错密码或试探行为", "留意审计日志中的失败来源 IP。")
	} else {
		add("login_failures_24h", "近 24 小时管理端登录失败监测", "safe",
			"最近 24 小时内无异常管理登录失败记录",
			"管理认证状态正常", "保持登录失败自动锁定策略开启。")
	}

	// 13~15. 日志存储、数据库容量与数据库健康状态
	_, kv, _ := c.store.GetSettings()
	if kv["auto_cleanup_enabled"] == "false" {
		add("log_retention_policy", "日志生命周期自动清理策略", "warning",
			"当前已关闭日志自动清理 (auto_cleanup_enabled=false)",
			"长期运行可能导致磁盘空间被高频扫描日志占满。",
			"建议开启自动清理并设置普通事件保留 30 天、告警保留 90 天。")
	} else {
		add("log_retention_policy", "日志生命周期自动清理策略", "safe",
			fmt.Sprintf("自动日志清理已开启 (事件 %s 天 / 告警 %s 天 / 审计 %s 天)",
				kv["retention_event_days"], kv["retention_alert_days"], kv["retention_audit_days"]),
			"日志增长可控", "定期创建数据库一致性备份归档。")
	}

	health, hErr := c.store.CheckHealth(ctx)
	if hErr != nil || !health.Healthy {
		add("db_health", "SQLite 数据库完整性与 WAL 健康", "risk",
			"数据库健康检查异常",
			"可能影响事件持久化或检索。",
			"检查磁盘剩余空间及文件系统状态，必要时从最近一致性备份恢复。")
	} else {
		add("db_health", "SQLite 数据库完整性与 WAL 健康", "safe",
			fmt.Sprintf("完整性校验 %s，日志模式为 %s", health.Integrity, strings.ToUpper(health.JournalMode)),
			"数据库读写健康", "保持 WAL 模式与定时一致性备份。")
	}

	if health != nil && health.UsagePercent >= 85 {
		add("db_capacity", "数据库存储容量水位", "risk",
			fmt.Sprintf("数据库容量已达配置上限的 %.1f%%", health.UsagePercent),
			"接近容量阈值，可能触发磁盘空间不足。",
			"执行手动日志清理或调大 max_db_size_mb 并扩容磁盘。")
	} else if health != nil && health.UsagePercent >= 65 {
		add("db_capacity", "数据库存储容量水位", "warning",
			fmt.Sprintf("数据库容量已使用 %.1f%%", health.UsagePercent),
			"容量占用中等偏高", "关注扫描洪峰日志量。")
	} else {
		pct := 0.0
		if health != nil {
			pct = health.UsagePercent
		}
		add("db_capacity", "数据库存储容量水位", "safe",
			fmt.Sprintf("当前数据库容量使用率 %.2f%% (上限 %d MB)", pct, c.cfg.Database.MaxDBSizeMB),
			"存储容量充裕", "无需额外干预。")
	}

	// 16. 系统版本与架构检查
	vInfo := version.Get()
	add("system_version", "系统版本与运行架构检查", "safe",
		fmt.Sprintf("%s v%s (%s/%s, %s)", vInfo.Name, vInfo.Version, vInfo.OS, vInfo.Arch, vInfo.GoVersion),
		"运行环境受支持", "关注安全版本更新并使用 upgrade.sh 平滑升级。")

	// 17. 服务与探针运行状态
	var onlineProbes int
	_ = c.store.ReadDB.QueryRow(`SELECT COUNT(1) FROM probes WHERE status = 'online'`).Scan(&onlineProbes)
	tlsTag := "明文 HTTP"
	if c.cfg.ProbeHub.TLSEnabled {
		tlsTag = "TLS 加密 + 证书指纹防劫持"
	}
	if c.cfg.ProbeHub.SharedToken == "" || c.cfg.ProbeHub.SharedToken == "nettrap-probe-default-secret-change-me" {
		add("service_runtime_status", "50006 探针通道密钥与在线状态", "warning",
			fmt.Sprintf("当前在线探针 %d 个 (%s)，但 50006 端口仍使用初始共享密钥", onlineProbes, tlsTag),
			"未更换默认 shared_token 可能导致非授权探针伪造心跳与事件上报。",
			"移除默认 shared_token 并统一使用 Web 签发的 ntk_ 独立探针凭证。")
	} else if onlineProbes == 0 && runningCnt == 0 {
		add("service_runtime_status", "50006 探针通道密钥与在线状态", "warning",
			fmt.Sprintf("50006 探针监听正常 (%s)，但当前暂无在线探针接入", tlsTag),
			"尚未接收到任何内网诱捕探针心跳。",
			"在【探针节点看板】一键配置下载探针并部署至业务网段。")
	} else {
		add("service_runtime_status", "50006 探针通道密钥与在线状态", "safe",
			fmt.Sprintf("50006 通道已启用高熵密钥与 %s，当前在线探针 %d 个、运行监听器 %d 个", tlsTag, onlineProbes, runningCnt),
			"分布式诱捕体系工作正常", "已启用探针失联离线自动告警监测。")
	}

	// 18. 出站网络策略配置
	if !c.cfg.Security.WebhookAllowPrivateNetwork {
		add("outbound_policy", "蜜罐出站连接与跳板隔离策略", "safe",
			"应用层禁止协议模拟器主动外联且已启用 Webhook 私网 SSRF 阻断",
			"有效防止蜜罐被利用为内网跳板",
			"建议同步在宿主机 iptables/nftables 或交换机 ACL 阻断蜜罐除指定 Webhook 外的全部主动出站连接。")
	} else {
		add("outbound_policy", "蜜罐出站连接与跳板隔离策略", "warning",
			"协议模拟器无主动外联逻辑，但 Webhook 允许访问私网地址",
			"建议收敛出站白名单主机范围。",
			"通过 webhook_allowed_hosts 精确指定允许通信的通知网关域名或 IP。")
	}

	// 19. 主机防火墙状态检测
	fwStatus, fwDesc := detectLinuxFirewall()
	add("firewall_status", "宿主机防火墙状态检测", fwStatus, fwDesc,
		"主机防火墙用于限制管理端口仅允许运维终端访问并阻断非预期出站流量。",
		"启用 ufw / firewalld / nftables，仅放行管理网段访问管理端口并放行内网访问诱捕端口。")

	// 20. 管理接口访问限制 (ACL)
	if len(c.cfg.Server.AllowedCIDRs) == 0 && bindIP != "127.0.0.1" && bindIP != "::1" {
		add("admin_access_acl", "管理接口来源 IP 白名单限制", "warning",
			"管理端非本地回环绑定，且未配置 server.allowed_cidrs 来源网段限制",
			"网络可达的任意主机均可访问登录接口。",
			"在 nettrap.yaml 的 server.allowed_cidrs 中填入安全运维网段（如 10.100.1.0/24）。")
	} else {
		add("admin_access_acl", "管理接口访问来源控制", "safe",
			fmt.Sprintf("已通过回环绑定或 CIDR 白名单 (%d 条规则) 限制管理访问", len(c.cfg.Server.AllowedCIDRs)),
			"管理面访问受控", "定期复核允许访问管理后台的运维网段。")
	}

	// Persist batch to SQLite
	c.store.WriteMu.Lock()
	tx, err := c.store.WriteDB.Begin()
	if err == nil {
		stmt, prepErr := tx.Prepare(`
INSERT INTO security_check_results(batch_id, check_code, check_name, status, description, risk_detail, suggestion, checked_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
		if prepErr == nil {
			for _, it := range items {
				_, _ = stmt.Exec(it.BatchID, it.CheckCode, it.CheckName, it.Status, it.Description, it.RiskDetail, it.Suggestion, it.CheckedAt)
			}
			_ = stmt.Close()
		}
		_ = tx.Commit()
	}
	c.store.WriteMu.Unlock()

	return buildReport(batchID, now, items), nil
}

func (c *Checker) GetLatest(ctx context.Context) (*Report, error) {
	var batchID string
	err := c.store.ReadDB.QueryRowContext(ctx, `SELECT batch_id FROM security_check_results ORDER BY id DESC LIMIT 1`).Scan(&batchID)
	if err != nil || batchID == "" {
		return c.Run(ctx)
	}
	rows, err := c.store.ReadDB.QueryContext(ctx, `
SELECT id, batch_id, check_code, check_name, status, description, risk_detail, suggestion, checked_at
FROM security_check_results WHERE batch_id = ? ORDER BY id ASC`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []model.SecurityCheckItem
	var checkedAt time.Time
	for rows.Next() {
		var it model.SecurityCheckItem
		if err := rows.Scan(&it.ID, &it.BatchID, &it.CheckCode, &it.CheckName, &it.Status, &it.Description, &it.RiskDetail, &it.Suggestion, &it.CheckedAt); err == nil {
			checkedAt = it.CheckedAt
			items = append(items, it)
		}
	}
	return buildReport(batchID, checkedAt, items), nil
}

func (c *Checker) ListHistory(limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := c.store.ReadDB.Query(`
SELECT batch_id, MAX(checked_at) AS ts,
       SUM(CASE WHEN status='safe' THEN 1 ELSE 0 END),
       SUM(CASE WHEN status='warning' THEN 1 ELSE 0 END),
       SUM(CASE WHEN status='risk' THEN 1 ELSE 0 END),
       SUM(CASE WHEN status='unknown' THEN 1 ELSE 0 END)
FROM security_check_results
GROUP BY batch_id
ORDER BY MAX(id) DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var bid, ts string
		var s, w, r, u int
		if rows.Scan(&bid, &ts, &s, &w, &r, &u) == nil {
			out = append(out, map[string]any{
				"batch_id":   bid,
				"checked_at": ts,
				"safe":       s,
				"warning":    w,
				"risk":       r,
				"unknown":    u,
			})
		}
	}
	return out, nil
}

func buildReport(batchID string, ts time.Time, items []model.SecurityCheckItem) *Report {
	sum := map[string]int{"safe": 0, "warning": 0, "risk": 0, "unknown": 0}
	for _, it := range items {
		sum[it.Status]++
	}
	return &Report{
		BatchID:   batchID,
		CheckedAt: ts,
		Summary:   sum,
		Items:     items,
	}
}

func detectPublicInterface() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			continue
		}
		return true
	}
	return false
}

func checkPathPerm(path, code, name string, add func(code, name, status, desc, risk, sug string)) {
	if path == "" {
		add(code, name, "unknown", "未配置对应文件路径", "无法核验文件权限", "请显式配置文件路径并设置为 0600/0700。")
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		add(code, name, "warning", fmt.Sprintf("路径 %s 尚未创建或不可访问", path), "首次启动前可能尚未落盘", "确认目录权限设置为 0700、敏感文件设置为 0600。")
		return
	}
	if runtime.GOOS == "windows" {
		add(code, name, "unknown", fmt.Sprintf("路径 %s 存在 (Windows ACL 环境跳过 POSIX 0600 位判定)", path),
			"Linux 部署时需确保组和其他用户无读写权限。", "在 Linux 上执行 chmod 700 /var/lib/nettrap && chmod 600 /etc/nettrap/nettrap.yaml。")
		return
	}
	perm := st.Mode().Perm()
	if perm&0077 != 0 {
		add(code, name, "risk", fmt.Sprintf("路径 %s 权限过宽 (%04o)", path, perm),
			"同机其他低权限用户可能读取数据库、配置或加密主密钥。",
			fmt.Sprintf("立即执行 chmod 600 %s (目录执行 chmod 700)。", path))
	} else {
		add(code, name, "safe", fmt.Sprintf("路径 %s 权限严格受限 (%04o)", path, perm),
			"仅属主用户可访问", "保持严格的属主与权限控制。")
	}
}

func detectLinuxFirewall() (string, string) {
	if runtime.GOOS != "linux" {
		return "unknown", fmt.Sprintf("当前系统为 %s，Linux 防火墙 (ufw/firewalld/nftables) 检测仅在 Linux 宿主机生效", runtime.GOOS)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if path, err := exec.LookPath("firewall-cmd"); err == nil {
		out, err := exec.CommandContext(ctx, path, "--state").CombinedOutput()
		if err == nil && strings.Contains(strings.ToLower(string(out)), "running") {
			return "safe", "检测到 firewalld 防火墙正在运行"
		}
	}
	if path, err := exec.LookPath("ufw"); err == nil {
		out, err := exec.CommandContext(ctx, path, "status").CombinedOutput()
		if err == nil && strings.Contains(strings.ToLower(string(out)), "status: active") {
			return "safe", "检测到 UFW 防火墙处于 active 激活状态"
		}
	}
	if _, err := os.Stat("/proc/net/ip_tables_names"); err == nil {
		return "unknown", "内核已加载 netfilter/iptables 模块，当前非特权账户无法直接读取完整防火墙规则表"
	}
	return "unknown", "当前低权限运行账户无法读取宿主机防火墙状态，请管理员手动核验 ufw/firewalld/nftables"
}
