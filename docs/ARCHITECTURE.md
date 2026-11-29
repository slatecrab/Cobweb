# NetTrap 系统架构设计文档（阶段 1 交付物）

## 1. 系统定位与总体架构

**NetTrap** 是一款运行于 x86_64（兼容 ARM64）Linux 环境上的轻量级企业内网主动诱捕与安全事件监测平台。系统通过独立生命周期的低交互多协议蜜罐监听器捕获内网端口扫描、服务探测、暴力认证尝试、Web 路径枚举、Redis/SMB/RDP/MSSQL 协议探测等横向移动行为，经由有界异步队列进入统一事件总线、行为关联检测引擎、IP 行为画像引擎、动态时间衰减风险评分引擎、攻击时间线模块以及告警与多渠道 Webhook 通知模块，并通过深色 SOC 风格的 Vue 3 Web 控制台与 WebSocket 实时流呈现。

### 1.1 总体架构图

```mermaid
flowchart TD
    Attacker["内网扫描源 / 探测客户端"]

    subgraph Listeners["独立蜜罐监听层 (Bounded Concurrency & Isolation)"]
        L_FTP["21/FTP 模拟器"]
        L_SSH["22/SSH 模拟器"]
        L_HTTP["80/8080 HTTP 模拟器"]
        L_HTTPS["443/8443 HTTPS 模拟器"]
        L_SMB["445/SMB 模拟器"]
        L_MSSQL["1433/MSSQL 模拟器"]
        L_RDP["3389/RDP 模拟器"]
        L_REDIS["6379/Redis 模拟器"]
        L_NACOS["8848/Nacos HTTP 模拟器"]
    end

    subgraph Pipeline["异步事件与分析引擎 (Bounded Channels)"]
        EventBus["统一事件采集队列 (Event Bus & Batch Writer)"]
        Detector["扫描与异常行为识别引擎 (Sliding Window + Rule Engine)"]
        Profiler["IP 行为画像引擎 (Cache + Persistence + Auto Tagging)"]
        RiskEngine["动态风险评分引擎 (Weighted Score + Exponential Decay)"]
        Timeline["攻击行为时间线聚合引擎"]
        AlertMgr["告警抑制/去重/聚合中心"]
        NotifyQueue["异步 Webhook 推送队列 (钉钉 / 飞书 / 通用 HTTP + SSRF 防护)"]
    end

    subgraph Storage["持久化与生命周期层"]
        SQLite[("SQLite (WAL + busy_timeout)\n/var/lib/nettrap/nettrap.db")]
        TaskScheduler["后台任务调度器\n(日志清理 / 一致性备份 / 风险衰减 / 安全巡检)"]
    end

    subgraph Management["安全管理控制平面 (默认绑定管理地址 127.0.0.1)"]
        Auth["认证 / 会话 / CSRF / 登录限流 / 审计"]
        REST["RESTful API 服务"]
        WSHub["WebSocket 实时推送中心 (/events, /alerts, /ip-profiles)"]
        SecCheck["部署环境系统安全检查器"]
        WebUI["Vue 3 + TS + Element Plus + ECharts SOC 控制台"]
    end

    Attacker --> Listeners
    Listeners -->|"标准化 Event"| EventBus
    EventBus -->|"批量事务写入"| SQLite
    EventBus -->|"实时推送"| WSHub
    EventBus -->|"流式分发"| Detector
    EventBus -->|"画像累计"| Profiler
    Detector -->|"行为聚合事件 / 命中规则"| Profiler
    Detector -->|"触发告警"| AlertMgr
    Profiler -->|"行为特征输入"| RiskEngine
    RiskEngine -->|"更新分值 & 历史"| SQLite
    RiskEngine -->|"画像变更推送"| WSHub
    EventBus --> Timeline
    AlertMgr --> Timeline
    AlertMgr -->|"持久化告警"| SQLite
    AlertMgr -->|"实时告警推送"| WSHub
    AlertMgr -->|"入队通知"| NotifyQueue
    NotifyQueue -->|"签名加密 & SSRF 校验"| ExternalWebhook["钉钉 / 飞书 / Webhook"]
    TaskScheduler <--> SQLite
    SecCheck --> SQLite
    REST <--> Auth
    REST <--> SQLite
    REST <--> Listeners
    WebUI <-->|"HTTPS / HTTP + Cookie + CSRF"| REST
    WebUI <-->|"WebSocket"| WSHub
```

---

## 2. 项目目录结构与模块划分

```text
nettrap/
├── cmd/
│   └── nettrap/                # 二进制主入口，负责配置加载、模块装配、优雅启停与前端静态资源托管
├── configs/
│   └── nettrap.yaml            # 默认配置模板（管理端默认绑定 127.0.0.1:8090，数据库默认 /var/lib/nettrap/nettrap.db）
├── docs/
│   ├── ARCHITECTURE.md         # 系统架构设计文档
│   └── STAGE_PROGRESS.md       # 分阶段开发、编译、测试与验收记录
├── internal/
│   ├── version/                # 版本号、构建时间、Git Commit 元信息
│   ├── config/                 # YAML 配置解析、环境变量覆盖、默认值校验与安全权限检查
│   ├── logger/                 # 结构化日志封装（log/slog，JSON/Text 输出、级别控制）
│   ├── crypto/                 # 密码哈希（bcrypt/argon2）、AES-256-GCM 密钥加解密、敏感字段脱敏、自签名 TLS 证书生成
│   ├── storage/                # SQLite 连接管理（WAL/busy_timeout）、版本化迁移、批量写入、VACUUM INTO 一致性备份与恢复、容量健康检查
│   ├── model/                  # 统一领域数据结构（Event, Alert, Listener, IPProfile, Rule, Timeline 等）
│   ├── auth/                   # 管理员初始化（禁止固定默认密码）、登录限流、Session 管理、CSRF Token、密码修改、操作审计
│   ├── listener/               # 监听器管理器、独立 Goroutine 生命周期状态机、连接限流与单 IP 并发控制
│   ├── protocol/               # 低交互协议模拟器（FTP, SSH, HTTP, HTTPS, SMB, MSSQL, RDP, Redis, Nacos-8848）
│   ├── event/                  # 统一事件队列、批量入库 Worker、多维日志查询/聚合/后台导出
│   ├── ws/                     # WebSocket Hub（/api/ws/events, /api/ws/alerts, /api/ws/ip-profiles），带慢客户端背压保护
│   ├── detector/               # 滑动时间窗口行为检测引擎（多端口扫描、高频访问、路径扫描、认证暴破、协议异常、自定义规则）与事件聚合
│   ├── profile/                # IP 行为画像引擎、内存热缓存 + SQLite 持久化、自动行为标签与自定义标签
│   ├── risk/                   # 动态风险评分引擎、多维权重计算、指数时间衰减调度、历史分值轨迹与评分拆解详情
│   ├── timeline/               # 攻击行为时间线查询、关联告警/聚合事件映射、连续重复事件动态折叠
│   ├── alert/                  # 告警生成、冷却抑制、指纹去重、聚合计数、状态流转与处理备注记录
│   ├── notify/                 # 钉钉/飞书/通用 Webhook 渠道管理、规则匹配、异步重试退避队列、SSRF 防护
│   ├── security/               # 系统安全检查引擎（20 项环境/权限/绑定地址/密码/防火墙/出站策略/容量健康检测）
│   ├── task/                   # 后台任务调度器与任务跟踪（日志生命周期自动/手动清理、异步导出、定时风险衰减）
│   └── api/                    # HTTP Server、统一鉴权/CSRF/限流中间件、全部 RESTful 路由处理器及集成测试
├── web/                        # Vue 3 + TypeScript + Vite + Element Plus + Pinia + ECharts 安全运营控制台源码
│   ├── src/
│   │   ├── api/                # Axios 封装、CSRF 自动注入、统一错误处理与全部后端接口类型定义
│   │   ├── stores/             # Pinia 状态管理（认证与初始化状态、全局系统状态、实时流控制）
│   │   ├── composables/        # WebSocket 自动重连与消息分发 Hook
│   │   ├── layouts/            # 深色 SOC 侧边栏主布局
│   │   ├── components/         # 风险等级徽章、评分详情弹窗、JSON 查看器、折叠时间轴组件
│   │   ├── router/             # 路由配置与未初始化/未登录守卫
│   │   └── views/              # 11 个核心业务页面 + 首次初始化向导 + 登录页
│   └── package.json
├── deploy/
│   ├── systemd/nettrap.service # Linux systemd 服务单元（含最小权限与安全加固指令）
│   ├── Dockerfile              # 多阶段构建镜像（Node 构建前端 + Go 纯静态编译后端 + 精简运行环境）
│   └── docker-compose.yml      # 容器编排配置（持久化数据卷、端口映射与资源限制）
├── scripts/
│   ├── install.sh              # Linux 一键安装脚本（支持 Ubuntu/Debian/Rocky/AlmaLinux）
│   ├── uninstall.sh            # 卸载脚本（支持保留或清理配置与数据）
│   └── upgrade.sh              # 平滑升级脚本（自动备份数据库与配置后替换二进制重启）
├── Makefile                    # 跨平台编译（linux/amd64, linux/arm64）、测试与打包自动化
└── README.md                   # 部署、运维、架构与安全说明文档
```

---

## 3. 数据库设计（SQLite WAL 模式）

### 3.1 连接与运行参数

- 默认路径：`/var/lib/nettrap/nettrap.db`（支持配置文件覆盖，开发环境可使用本地数据目录）。
- 初始化 PRAGMA：
  - `PRAGMA journal_mode = WAL;`
  - `PRAGMA synchronous = NORMAL;`
  - `PRAGMA busy_timeout = 10000;`
  - `PRAGMA foreign_keys = ON;`
  - `PRAGMA temp_store = MEMORY;`
  - `PRAGMA cache_size = -32000;`（约 32MB 页缓存）
- 读写分离连接池策略：写连接池 `MaxOpenConns(1)` 配合批量写入队列彻底消除 `SQLITE_BUSY` 写锁争用；读连接池 `MaxOpenConns(8)` 支持高并发查询。
- 一致性备份：采用 `VACUUM INTO 'backup_path.db'` 在线生成事务一致的快照文件，绝不直接裸拷贝运行中的 `.db` 文件；恢复前执行 `PRAGMA integrity_check` 校验备份完整性。

### 3.2 19 张核心数据表结构

1. **`users`（管理员与预留多用户表）**
   - `id` INTEGER PRIMARY KEY AUTOINCREMENT
   - `username` TEXT UNIQUE NOT NULL
   - `password_hash` TEXT NOT NULL（bcrypt cost=12）
   - `role` TEXT NOT NULL DEFAULT 'admin'
   - `is_active` INTEGER NOT NULL DEFAULT 1
   - `failed_attempts` INTEGER NOT NULL DEFAULT 0
   - `locked_until` DATETIME
   - `password_changed_at` DATETIME NOT NULL
   - `last_login_at` DATETIME
   - `last_login_ip` TEXT
   - `created_at` DATETIME NOT NULL, `updated_at` DATETIME NOT NULL

2. **`sessions`（登录会话与 CSRF 令牌表）**
   - `id` TEXT PRIMARY KEY（256-bit 随机 Session ID 的 SHA-256 摘要存储）
   - `user_id` INTEGER NOT NULL REFERENCES `users(id)` ON DELETE CASCADE
   - `csrf_token` TEXT NOT NULL
   - `ip_address` TEXT NOT NULL
   - `user_agent` TEXT NOT NULL
   - `expires_at` DATETIME NOT NULL
   - `last_seen_at` DATETIME NOT NULL
   - `created_at` DATETIME NOT NULL

3. **`listeners`（蜜罐监听器配置与运行状态表）**
   - `id` INTEGER PRIMARY KEY AUTOINCREMENT
   - `name` TEXT NOT NULL
   - `bind_ip` TEXT NOT NULL DEFAULT '0.0.0.0'
   - `port` INTEGER NOT NULL
   - `protocol` TEXT NOT NULL（`ftp`/`ssh`/`http`/`https`/`smb`/`mssql`/`rdp`/`redis`/`nacos`）
   - `service_name` TEXT NOT NULL
   - `enabled` INTEGER NOT NULL DEFAULT 1
   - `auto_start` INTEGER NOT NULL DEFAULT 1
   - `banner` TEXT NOT NULL DEFAULT ''
   - `simulation_policy` TEXT NOT NULL DEFAULT '{}'（JSON：超时、响应模板、TLS 证书配置、单 IP 最大连接数、最大请求体）
   - `status` TEXT NOT NULL DEFAULT 'Stopped'（`Running`/`Stopped`/`Failed`/`Port Conflict`/`Permission Denied`/`Configuration Error`）
   - `last_error` TEXT NOT NULL DEFAULT ''
   - `started_at` DATETIME
   - `total_connections` INTEGER NOT NULL DEFAULT 0
   - `total_events` INTEGER NOT NULL DEFAULT 0
   - `created_at` DATETIME NOT NULL, `updated_at` DATETIME NOT NULL
   - UNIQUE(`bind_ip`, `port`)

4. **`events`（统一安全事件原始日志表）**
   - `event_id` TEXT PRIMARY KEY（UUIDv4 / 时间有序唯一 ID）
   - `event_type` TEXT NOT NULL
   - `event_level` TEXT NOT NULL（`INFO`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`）
   - `source_ip` TEXT NOT NULL
   - `source_port` INTEGER NOT NULL
   - `destination_ip` TEXT NOT NULL
   - `destination_port` INTEGER NOT NULL
   - `protocol` TEXT NOT NULL
   - `service_name` TEXT NOT NULL
   - `listener_id` INTEGER NOT NULL DEFAULT 0
   - `timestamp` DATETIME NOT NULL
   - `duration_ms` INTEGER NOT NULL DEFAULT 0
   - `session_id` TEXT NOT NULL
   - `request_method` TEXT NOT NULL DEFAULT ''
   - `request_uri` TEXT NOT NULL DEFAULT ''
   - `query_string` TEXT NOT NULL DEFAULT ''
   - `user_agent` TEXT NOT NULL DEFAULT ''
   - `referer` TEXT NOT NULL DEFAULT ''
   - `hostname` TEXT NOT NULL DEFAULT ''
   - `headers_json` TEXT NOT NULL DEFAULT '{}'
   - `tls_version` TEXT NOT NULL DEFAULT ''
   - `tls_sni` TEXT NOT NULL DEFAULT ''
   - `tls_info_json` TEXT NOT NULL DEFAULT '{}'
   - `client_banner` TEXT NOT NULL DEFAULT ''
   - `command_type` TEXT NOT NULL DEFAULT ''
   - `auth_username` TEXT NOT NULL DEFAULT ''
   - `auth_attempts` INTEGER NOT NULL DEFAULT 0
   - `status_code` INTEGER NOT NULL DEFAULT 0
   - `body_size` INTEGER NOT NULL DEFAULT 0
   - `request_summary` TEXT NOT NULL DEFAULT ''
   - `raw_data_summary` TEXT NOT NULL DEFAULT ''
   - `extra_json` TEXT NOT NULL DEFAULT '{}'
   - `detection_rule` TEXT NOT NULL DEFAULT ''
   - `risk_score` REAL NOT NULL DEFAULT 0
   - `tags_json` TEXT NOT NULL DEFAULT '[]'
   - `event_status` TEXT NOT NULL DEFAULT 'recorded'

5. **`behavior_events`（扫描与行为关联聚合事件表）**
   - `id` TEXT PRIMARY KEY
   - `behavior_name` TEXT NOT NULL
   - `event_type` TEXT NOT NULL
   - `event_level` TEXT NOT NULL
   - `description` TEXT NOT NULL
   - `source_ip` TEXT NOT NULL
   - `rule_id` INTEGER
   - `rule_name` TEXT NOT NULL DEFAULT ''
   - `event_count` INTEGER NOT NULL DEFAULT 1
   - `ports_json` TEXT NOT NULL DEFAULT '[]'
   - `services_json` TEXT NOT NULL DEFAULT '[]'
   - `event_ids_json` TEXT NOT NULL DEFAULT '[]'
   - `first_seen` DATETIME NOT NULL
   - `last_seen` DATETIME NOT NULL
   - `risk_delta` REAL NOT NULL DEFAULT 0
   - `alert_id` INTEGER DEFAULT 0
   - `created_at` DATETIME NOT NULL

6. **`alerts`（安全告警表）**
   - `id` INTEGER PRIMARY KEY AUTOINCREMENT
   - `alert_uid` TEXT UNIQUE NOT NULL
   - `title` TEXT NOT NULL
   - `alert_level` TEXT NOT NULL（`INFO`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`）
   - `alert_status` TEXT NOT NULL DEFAULT 'unhandled'（`unhandled`/`processing`/`resolved`/`ignored`）
   - `fingerprint` TEXT NOT NULL
   - `source_ip` TEXT NOT NULL
   - `destination_ip` TEXT NOT NULL DEFAULT ''
   - `destination_port` INTEGER NOT NULL DEFAULT 0
   - `ports_json` TEXT NOT NULL DEFAULT '[]'
   - `services_json` TEXT NOT NULL DEFAULT '[]'
   - `event_type` TEXT NOT NULL
   - `rule_id` INTEGER NOT NULL DEFAULT 0
   - `rule_name` TEXT NOT NULL DEFAULT ''
   - `behavior_event_id` TEXT NOT NULL DEFAULT ''
   - `event_count` INTEGER NOT NULL DEFAULT 1
   - `risk_score` REAL NOT NULL DEFAULT 0
   - `summary` TEXT NOT NULL DEFAULT ''
   - `notes` TEXT NOT NULL DEFAULT ''
   - `handle_history_json` TEXT NOT NULL DEFAULT '[]'
   - `first_seen` DATETIME NOT NULL
   - `last_seen` DATETIME NOT NULL
   - `created_at` DATETIME NOT NULL, `updated_at` DATETIME NOT NULL

7. **`alert_event_relations`（告警与原始事件多对多关联表）**
   - `id` INTEGER PRIMARY KEY AUTOINCREMENT
   - `alert_id` INTEGER NOT NULL REFERENCES `alerts(id)` ON DELETE CASCADE
   - `event_id` TEXT NOT NULL
   - `created_at` DATETIME NOT NULL
   - UNIQUE(`alert_id`, `event_id`)

8. **`detection_rules`（行为检测与自定义规则表）**
   - `id` INTEGER PRIMARY KEY AUTOINCREMENT
   - `code` TEXT UNIQUE NOT NULL
   - `name` TEXT NOT NULL
   - `description` TEXT NOT NULL
   - `rule_type` TEXT NOT NULL（`multi_port_scan`/`multi_service_scan`/`high_freq_port`/`high_freq_http`/`web_path_scan`/`high_freq_auth`/`protocol_anomaly`/`redis_dangerous_cmd`/`distributed_port_scan`/`custom`）
   - `window_seconds` INTEGER NOT NULL DEFAULT 60
   - `threshold` INTEGER NOT NULL DEFAULT 5
   - `condition_json` TEXT NOT NULL DEFAULT '{}'（自定义匹配表达式：URI 正则、端口列表、协议、Banner 关键词等）
   - `event_level` TEXT NOT NULL DEFAULT 'MEDIUM'
   - `risk_score` REAL NOT NULL DEFAULT 10
   - `generate_alert` INTEGER NOT NULL DEFAULT 1
   - `aggregate_enabled` INTEGER NOT NULL DEFAULT 1
   - `cooldown_seconds` INTEGER NOT NULL DEFAULT 300
   - `enabled` INTEGER NOT NULL DEFAULT 1
   - `is_builtin` INTEGER NOT NULL DEFAULT 0
   - `created_at` DATETIME NOT NULL, `updated_at` DATETIME NOT NULL

9. **`ip_profiles`（来源 IP 行为画像主表）**
   - `source_ip` TEXT PRIMARY KEY
   - `first_seen` DATETIME NOT NULL
   - `last_seen` DATETIME NOT NULL
   - `total_events` INTEGER NOT NULL DEFAULT 0
   - `total_alerts` INTEGER NOT NULL DEFAULT 0
   - `distinct_ports_count` INTEGER NOT NULL DEFAULT 0
   - `distinct_ports_json` TEXT NOT NULL DEFAULT '[]'
   - `distinct_services_count` INTEGER NOT NULL DEFAULT 0
   - `distinct_services_json` TEXT NOT NULL DEFAULT '[]'
   - `distinct_event_types_json` TEXT NOT NULL DEFAULT '{}'
   - `distinct_uris_count` INTEGER NOT NULL DEFAULT 0
   - `connection_count` INTEGER NOT NULL DEFAULT 0
   - `scan_count` INTEGER NOT NULL DEFAULT 0
   - `authentication_attempt_count` INTEGER NOT NULL DEFAULT 0
   - `anomaly_count` INTEGER NOT NULL DEFAULT 0
   - `current_risk_score` REAL NOT NULL DEFAULT 0
   - `raw_score_breakdown_json` TEXT NOT NULL DEFAULT '{}'
   - `max_risk_score` REAL NOT NULL DEFAULT 0
   - `risk_level` TEXT NOT NULL DEFAULT 'LOW'（`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`）
   - `last_decay_at` DATETIME NOT NULL
   - `last_event_id` TEXT NOT NULL DEFAULT ''
   - `last_event_summary` TEXT NOT NULL DEFAULT ''
   - `last_alert_id` INTEGER NOT NULL DEFAULT 0
   - `updated_at` DATETIME NOT NULL

10. **`ip_tags`（IP 自动与自定义行为标签表）**
    - `id` INTEGER PRIMARY KEY AUTOINCREMENT
    - `source_ip` TEXT NOT NULL
    - `tag` TEXT NOT NULL
    - `source_type` TEXT NOT NULL DEFAULT 'auto'（`auto`/`custom`）
    - `reason` TEXT NOT NULL DEFAULT ''
    - `created_at` DATETIME NOT NULL
    - UNIQUE(`source_ip`, `tag`)

11. **`ip_risk_history`（IP 风险分值变化与衰减历史表）**
    - `id` INTEGER PRIMARY KEY AUTOINCREMENT
    - `source_ip` TEXT NOT NULL
    - `score_before` REAL NOT NULL
    - `score_after` REAL NOT NULL
    - `delta` REAL NOT NULL
    - `risk_level` TEXT NOT NULL
    - `trigger_behavior` TEXT NOT NULL
    - `rule_name` TEXT NOT NULL DEFAULT ''
    - `event_id` TEXT NOT NULL DEFAULT ''
    - `decay_applied` REAL NOT NULL DEFAULT 0
    - `created_at` DATETIME NOT NULL

12. **`timeline_relations`（攻击行为时间线索引与聚合节点关联表）**
    - `id` INTEGER PRIMARY KEY AUTOINCREMENT
    - `source_ip` TEXT NOT NULL
    - `entry_type` TEXT NOT NULL（`event`/`behavior`/`alert`）
    - `ref_id` TEXT NOT NULL
    - `event_type` TEXT NOT NULL
    - `event_level` TEXT NOT NULL
    - `destination_port` INTEGER NOT NULL DEFAULT 0
    - `service_name` TEXT NOT NULL DEFAULT ''
    - `rule_name` TEXT NOT NULL DEFAULT ''
    - `summary` TEXT NOT NULL
    - `alert_id` INTEGER NOT NULL DEFAULT 0
    - `event_count` INTEGER NOT NULL DEFAULT 1
    - `occurred_at` DATETIME NOT NULL
    - `end_at` DATETIME NOT NULL

13. **`notification_channels`（钉钉/飞书/通用 Webhook 渠道表）**
    - `id` INTEGER PRIMARY KEY AUTOINCREMENT
    - `name` TEXT NOT NULL
    - `channel_type` TEXT NOT NULL（`dingtalk`/`feishu`/`webhook`）
    - `webhook_url` TEXT NOT NULL
    - `secret_encrypted` TEXT NOT NULL DEFAULT ''（AES-256-GCM 加密存储）
    - `headers_json` TEXT NOT NULL DEFAULT '{}'
    - `template` TEXT NOT NULL DEFAULT ''
    - `enabled` INTEGER NOT NULL DEFAULT 1
    - `cooldown_seconds` INTEGER NOT NULL DEFAULT 60
    - `created_at` DATETIME NOT NULL, `updated_at` DATETIME NOT NULL

14. **`notification_rules`（通知订阅过滤规则表）**
    - `id` INTEGER PRIMARY KEY AUTOINCREMENT
    - `channel_id` INTEGER NOT NULL REFERENCES `notification_channels(id)` ON DELETE CASCADE
    - `name` TEXT NOT NULL
    - `min_alert_level` TEXT NOT NULL DEFAULT 'MEDIUM'
    - `event_types_json` TEXT NOT NULL DEFAULT '[]'
    - `ports_json` TEXT NOT NULL DEFAULT '[]'
    - `services_json` TEXT NOT NULL DEFAULT '[]'
    - `rule_ids_json` TEXT NOT NULL DEFAULT '[]'
    - `source_ips_json` TEXT NOT NULL DEFAULT '[]'
    - `min_risk_score` REAL NOT NULL DEFAULT 0
    - `risk_levels_json` TEXT NOT NULL DEFAULT '[]'
    - `enabled` INTEGER NOT NULL DEFAULT 1
    - `created_at` DATETIME NOT NULL, `updated_at` DATETIME NOT NULL

15. **`notification_logs`（通知发送与重试记录表）**
    - `id` INTEGER PRIMARY KEY AUTOINCREMENT
    - `channel_id` INTEGER NOT NULL
    - `channel_name` TEXT NOT NULL
    - `channel_type` TEXT NOT NULL
    - `alert_id` INTEGER NOT NULL DEFAULT 0
    - `title` TEXT NOT NULL
    - `payload_summary` TEXT NOT NULL
    - `status` TEXT NOT NULL（`pending`/`success`/`failed`/`retrying`）
    - `http_status` INTEGER NOT NULL DEFAULT 0
    - `response_summary` TEXT NOT NULL DEFAULT ''
    - `error_message` TEXT NOT NULL DEFAULT ''
    - `retry_count` INTEGER NOT NULL DEFAULT 0
    - `max_retries` INTEGER NOT NULL DEFAULT 3
    - `next_retry_at` DATETIME
    - `sent_at` DATETIME
    - `created_at` DATETIME NOT NULL

16. **`system_settings`（系统配置与评分/生命周期参数键值表）**
    - `key` TEXT PRIMARY KEY
    - `value` TEXT NOT NULL
    - `category` TEXT NOT NULL
    - `description` TEXT NOT NULL DEFAULT ''
    - `updated_at` DATETIME NOT NULL

17. **`audit_logs`（安全与管理操作审计日志表）**
    - `id` INTEGER PRIMARY KEY AUTOINCREMENT
    - `user_id` INTEGER NOT NULL DEFAULT 0
    - `username` TEXT NOT NULL DEFAULT ''
    - `action` TEXT NOT NULL
    - `resource` TEXT NOT NULL
    - `detail` TEXT NOT NULL
    - `source_ip` TEXT NOT NULL
    - `status` TEXT NOT NULL（`success`/`failure`）
    - `created_at` DATETIME NOT NULL

18. **`security_check_results`（系统安全检查批次与明细历史表）**
    - `id` INTEGER PRIMARY KEY AUTOINCREMENT
    - `batch_id` TEXT NOT NULL
    - `check_code` TEXT NOT NULL
    - `check_name` TEXT NOT NULL
    - `status` TEXT NOT NULL（`safe`/`warning`/`risk`/`unknown`）
    - `description` TEXT NOT NULL
    - `risk_detail` TEXT NOT NULL
    - `suggestion` TEXT NOT NULL
    - `checked_at` DATETIME NOT NULL

19. **`background_tasks`（清理/备份/导出后台任务状态表）**
    - `id` TEXT PRIMARY KEY
    - `task_type` TEXT NOT NULL（`cleanup`/`backup`/`restore`/`export`/`decay`）
    - `status` TEXT NOT NULL（`pending`/`running`/`completed`/`failed`）
    - `params_json` TEXT NOT NULL DEFAULT '{}'
    - `result_json` TEXT NOT NULL DEFAULT '{}'
    - `error_message` TEXT NOT NULL DEFAULT ''
    - `started_at` DATETIME NOT NULL
    - `finished_at` DATETIME

### 3.3 关键索引与复合索引策略

兼顾高吞吐批量写入与多维检索性能，建立如下精选索引：
- `events`:
  - `idx_events_timestamp` ON `events(timestamp DESC)`
  - `idx_events_src_time` ON `events(source_ip, timestamp DESC)`
  - `idx_events_port_time` ON `events(destination_port, timestamp DESC)`
  - `idx_events_type_level_time` ON `events(event_type, event_level, timestamp DESC)`
  - `idx_events_service_time` ON `events(service_name, timestamp DESC)`
  - `idx_events_session` ON `events(session_id)`
- `alerts`:
  - `idx_alerts_status_time` ON `alerts(alert_status, last_seen DESC)`
  - `idx_alerts_src_ip` ON `alerts(source_ip, last_seen DESC)`
  - `idx_alerts_fingerprint` ON `alerts(fingerprint, alert_status)`
- `ip_profiles`:
  - `idx_ip_profiles_risk` ON `ip_profiles(current_risk_score DESC, last_seen DESC)`
  - `idx_ip_profiles_last_seen` ON `ip_profiles(last_seen DESC)`
- `ip_risk_history`: `idx_risk_history_ip_time` ON `ip_risk_history(source_ip, created_at DESC)`
- `timeline_relations`: `idx_timeline_ip_time` ON `timeline_relations(source_ip, occurred_at DESC)`
- `security_check_results`: `idx_seccheck_batch_time` ON `security_check_results(batch_id, checked_at DESC)`

---

## 4. 核心子系统详细设计

### 4.1 监听器独立生命周期与资源保护

每个监听器实例由 `ListenerRunner` 独立管理，包含专属 `context.Context`、`net.Listener`、活跃连接信号量（默认全局单监听器最大 256 并发连接）及单来源 IP 并发计数器（默认单 IP 每端口最多 16 并发连接）：

```mermaid
stateDiagram-v2
    [*] --> Stopped
    Stopped --> Running: Start() 绑定端口成功
    Stopped --> PortConflict: Start() EADDRINUSE
    Stopped --> PermissionDenied: Start() EACCES (如非特权绑定 <1024)
    Stopped --> ConfigurationError: 参数/TLS 证书校验失败
    Stopped --> Failed: 其他网络异常
    Running --> Stopped: Stop() 优雅关闭连接并释放端口
    Running --> Failed: 运行期致命 Socket 异常 (带 panic recover 隔离)
    PortConflict --> Running: 修改端口后 Restart()
    PermissionDenied --> Running: 授予 CAP_NET_BIND_SERVICE 或改端口后 Start()
    ConfigurationError --> Running: 修正配置后 Start()
    Failed --> Running: Restart()
```

- **安全红线落地**：所有协议处理器均设有 `ReadDeadline`/`WriteDeadline`（默认单次交互 10s，最大会话 30s）与 `io.LimitReader`（HTTP Body 默认上限 64KB，摘要保存上限 2KB）；密码字段（SSH 密码尝试、FTP `PASS`、HTTP `Authorization`/表单 `password`、Redis `AUTH`）统一脱敏为长度与掩码特征（如 `[REDACTED len=8]`），绝不明文落盘、绝不执行外部命令、绝不读写宿主文件系统、绝不向外发起任何代理或转发连接。

### 4.2 统一事件流与扫描行为识别流程

1. **采集标准化**：协议模拟器解析握手/请求特征，构造 `model.Event` 投递至有界缓冲通道 `eventCh`（容量 4096；满载时记录丢弃计数指标，绝不阻塞 Socket 释放）。
2. **批量持久化与实时分发**：`EventProcessor` 每 200ms 或攒满 100 条开启单事务批量写入 `events` 表，同时非阻塞广播至 `ws.Hub` 的 `/api/ws/events`。
3. **滑动窗口行为检测**：`Detector` 维护带自动过期淘汰的按 IP 内存时间窗口状态与全局端口目标统计：
   - 同一 IP 在 `W` 秒内访问 ≥ `N` 个不同端口 → 生成 `Multi-Port Scan` 聚合行为事件（`behavior_events`），保留全部原始 `event_id` 关联，且在冷却期内合并更新计数而非风暴式重复告警。
   - 同步检测多服务连续探测、单端口高频连接、HTTP 高频访问、Web 敏感扫描路径（`/.env`, `/.git/config`, `/actuator`, `/phpmyadmin`, `/nacos/v1/auth/users` 等）、高频认证尝试、协议异常、Redis 高危命令（`CONFIG SET dir`, `SLAVEOF`, `MODULE LOAD`, `FLUSHALL`）、多 IP 集中扫描同一端口及自定义规则匹配。

### 4.3 IP 行为画像与自动标签设计

- 每次原始事件或行为聚合事件到达时，`ProfileEngine` 更新内存热画像并批量异步刷新 `ip_profiles`：
  - 累计 `total_events`、`connection_count`、`scan_count`、`authentication_attempt_count`、`anomaly_count`、去重端口集合、去重服务集合、事件类型计数分布及 URI 去重计数（HyperLogLog/有界集合）。
  - **自动标签推导规则**：
    - 访问不同端口 ≥ 4 或命中端口扫描规则 → `Port Scanner`
    - 命中 Web 扫描路径或不同 URI ≥ 10 → `Web Scanner`
    - 探测 22/SSH → `SSH Probe`；6379/Redis → `Redis Probe`；445/SMB → `SMB Probe`；3389/RDP → `RDP Probe`；1433/MSSQL → `Database Probe`
    - 命中高频规则 → `High Frequency`
    - 访问不同服务 ≥ 3 → `Multi-Service`
    - 当前风险分值 ≥ 40 或命中高危命令/异常协议 → `Suspicious`
  - 同时支持管理员在画像详情页添加/删除 `Custom` 标签。

### 4.4 动态风险评分与指数时间衰减设计

来源 IP 的风险分值 $S(t) \in [0, 100]$ 严格避免“单次连接即高危”，采用**衰减后历史分 + 增量行为权重分**模型：

1. **时间指数衰减**：设上次评分更新时间为 $t_0$，当前时间为 $t$，半衰期为 $H$ 小时（默认 $H = 24$ 小时，后台可配置）：
   $$S_{\text{decayed}} = S(t_0) \cdot 2^{-(t - t_0)/H}$$
2. **增量行为计算**：
   $$\Delta S = B_{\text{action}} \cdot W_{\text{level}} \cdot W_{\text{repeat}} + W_{\text{multiservice}}$$
   - 基础行为分 $B_{\text{action}}$（全部存储在 `system_settings` 中支持动态配置）：单次普通连接 `1`、服务探测 `3`、HTTP 扫描路径 `5`、高频访问 `5`、异常协议 `10`、多端口扫描 `15`、高频认证尝试 `15`、Redis 异常命令 `15`、多服务连续探测 `25`、自定义规则按规则分值。
   - 重复抑制系数 $W_{\text{repeat}}$：对短时间内完全相同的单端口普通连接采用边际递减（防止普通健康检查误拉满 100 分），而对多端口/多服务/认证暴破赋予完整或递增权重。
   - 分值上限裁剪：$S(t) = \min(100, \text{round}(S_{\text{decayed}} + \Delta S, 2))$。
3. **风险等级映射**（区间可配置）：
   - `0 ~ 19.99`：`LOW`（低风险）
   - `20 ~ 39.99`：`MEDIUM`（中风险）
   - `40 ~ 69.99`：`HIGH`（高风险）
   - `70 ~ 100`：`CRITICAL`（严重）
4. **后台定时衰减任务**：调度器每 15 分钟扫描活跃高分 IP 执行静默时间衰减并写入 `ip_risk_history`，确保长期未再活动的 IP 分值自然回落。

### 4.5 攻击行为时间线与动态折叠设计

- `TimelineService` 按来源 IP、时间范围、端口、事件类型、事件等级、是否关联告警查询纵向行为序列。
- **连续重复折叠算法**：在查询结果流上，若相邻事件满足同一 `source_ip`、同一 `destination_port`、同一 `event_type` 且间隔在聚合窗口（如 10 分钟）内连续出现 ≥ 3 次，自动折叠为一个复合时间线节点（展示总次数、起止时间范围、代表摘要及子事件 ID 列表），前端支持一键展开查看明细事件并跳转日志或告警详情。

---

## 5. API 规范总览

所有管理端 API 挂载于 `/api` 前缀下，响应统一 JSON 信封 `{"code": 0, "message": "ok", "data": ...}`：

| 模块 | 方法与路径 | 说明 |
|---|---|---|
| 初始化与认证 | `GET /api/auth/setup-status`, `POST /api/auth/setup` | 首次启动强制管理员初始化（禁止固定默认密码） |
| 认证 | `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/change-password`, `GET /api/auth/sessions` | 登录限流、HttpOnly+SameSite Cookie、CSRF Header 校验 |
| Dashboard | `GET /api/dashboard/overview`, `/trends`, `/top-ips`, `/top-ports`, `/top-services`, `/risk-ranking` | 全量真实聚合统计 |
| 事件日志 | `GET /api/events`, `GET /api/events/:id`, `GET /api/events/aggregate`, `GET /api/events/export` | 多维分页检索、聚合图表、CSV/JSON 限流导出 |
| 告警中心 | `GET /api/alerts`, `GET /api/alerts/:id`, `PATCH /api/alerts/:id`, `GET /api/alerts/:id/events` | 状态流转、处理备注与历史记录、关联原始日志 |
| IP 画像 | `GET /api/ip-profiles`, `/:ip`, `/:ip/events`, `/:ip/timeline`, `/:ip/risk-history`, `/:ip/ports`, `/:ip/services`, `/:ip/score-detail`, `POST /:ip/tags`, `DELETE /:ip/tags/:tag` | 画像列表、风险拆解、标签管理与详情钻取 |
| 时间线 | `GET /api/timeline`, `GET /api/timeline/:id` | 全局/单 IP 纵向攻击时间线及折叠节点展开详情 |
| 监听器 | `GET /api/listeners`, `POST /api/listeners`, `PUT /:id`, `DELETE /:id`, `POST /:id/start`, `POST /:id/stop`, `POST /:id/restart`, `GET /api/listeners/certs`, `POST /api/listeners/certs` | 动态启停、独立状态与错误展示、HTTPS 证书管理 |
| 检测规则 | `GET /api/rules`, `POST /api/rules`, `PUT /api/rules/:id`, `DELETE /api/rules/:id` | 内置与自定义检测规则及评分配置 |
| 通知管理 | `GET/POST /api/notifications/channels`, `PUT/DELETE /api/notifications/channels/:id`, `GET/POST/PUT/DELETE /api/notifications/rules`, `POST /api/notifications/test`, `GET /api/notifications/logs`, `POST /api/notifications/logs/:id/retry` | 钉钉加签、飞书签名校验、通用 Webhook、测试与失败重试 |
| 系统管理 | `GET /api/system/status`, `GET/PUT /api/system/settings`, `GET /api/system/audit`, `POST /api/system/backup`, `GET /api/system/backups`, `POST /api/system/restore`, `POST /api/system/cleanup`, `GET /api/system/tasks` | 容量检查、一致性备份恢复、按保留期/类型清理、任务跟踪 |
| 安全检查 | `GET /api/security/checks`, `POST /api/security/checks/run`, `GET /api/security/checks/history` | 20 项环境安全自检、建议与历史批次 |
| WebSocket | `/api/ws/events`, `/api/ws/alerts`, `/api/ws/ip-profiles` | 鉴权实时流推送 |
