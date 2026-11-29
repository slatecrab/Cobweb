# NetTrap 分阶段开发与验收记录

## 阶段 1：架构设计（已完成）
- **完成内容**：项目目录骨架、系统总体架构图、19 张 SQLite 数据表与复合索引设计、RESTful + WebSocket API 设计、监听器独立状态机、事件流、IP 画像、动态风险评分（含时间指数衰减）与时间线折叠设计。
- **涉及文件**：`docs/ARCHITECTURE.md`, `go.mod`, `Makefile`, `.gitignore`, `configs/nettrap.yaml`, `internal/version/*`, `cmd/nettrap/main.go`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 通过。

## 阶段 2：基础后端（已完成）
- **完成内容**：配置解析与校验、slog 结构化日志、SQLite WAL 数据库与 19 张表版本化迁移、一致性在线备份恢复、管理员首次初始化（无默认密码）、登录失败限制、Cookie+CSRF 保护、密码修改、系统审计及 systemd 服务文件。
- **涉及文件**：`internal/config/*`, `internal/logger/*`, `internal/crypto/*`, `internal/model/*`, `internal/storage/*`, `internal/auth/*`, `internal/api/*`, `cmd/nettrap/main.go`, `deploy/systemd/nettrap.service`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 6 个包全部 PASS。

## 阶段 3：监听器与多协议模拟（已完成）
- **完成内容**：监听器独立生命周期管理器、端口冲突与权限拒绝精确诊断、单端口及单 IP 连接限流、HTTPS 证书管理，以及 FTP/SSH/HTTP/HTTPS/Nacos-8848/Redis/SMB/RDP/MSSQL 低交互模拟与密码脱敏。
- **涉及文件**：`internal/protocol/*`, `internal/listener/*`, `internal/api/listener_handlers.go`, `internal/api/server.go`, `cmd/nettrap/main.go`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 全部 PASS。

## 阶段 4：事件系统（已完成）
- **完成内容**：有界异步事件采集队列、SQLite 批量事务写入、多维日志检索与详情关联、8 维度日志聚合、CSV/JSON 导出及 WebSocket 实时推送中心。
- **涉及文件**：`internal/ws/hub.go`, `internal/event/service.go`, `internal/event/event_test.go`, `internal/api/event_handlers.go`, `internal/api/server.go`, `cmd/nettrap/main.go`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 全部 PASS。

## 阶段 5：扫描行为识别与事件聚合（已完成）
- **完成内容**：滑动时间窗口行为检测引擎（多端口/多服务扫描、单端口/HTTP 高频访问、Web 敏感路径扫描、高频认证尝试、协议异常、Redis 高危命令、多源集中探测、自定义规则）、行为聚合事件持久化、冷却抑制与告警指纹去重关联、规则 CRUD API。
- **涉及文件**：`internal/alert/manager.go`, `internal/detector/engine.go`, `internal/detector/detector_test.go`, `internal/api/rule_handlers.go`, `internal/api/server.go`, `cmd/nettrap/main.go`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 全部 PASS。

## 阶段 6：IP 行为画像系统（已完成）
- **完成内容**：IP 行为画像实时更新与持久化、自动行为标签（Port Scanner / Web Scanner / SSH Probe / Redis Probe / SMB Probe / RDP Probe / Database Probe / High Frequency / Multi-Service / Suspicious）、自定义标签管理、24h/7d/30d 时间范围统计与端口访问趋势 API。
- **涉及文件**：`internal/profile/service.go`, `internal/profile/profile_test.go`, `internal/api/profile_handlers.go`, `internal/api/server.go`, `cmd/nettrap/main.go`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 全部 PASS。

## 阶段 7：动态风险评分引擎（已完成）
- **完成内容**：多维行为加权评分、重复普通连接边际递减、半衰期指数时间衰减、评分历史轨迹持久化、分值拆解详情 API 及 Dashboard 6 个统计与排行接口。
- **涉及文件**：`internal/risk/engine.go`, `internal/risk/risk_test.go`, `internal/api/dashboard_handlers.go`, `internal/api/server.go`, `cmd/nettrap/main.go`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 全部 PASS。

## 阶段 8：攻击行为时间线（已完成）
- **完成内容**：IP 时间线与全局攻击时间线查询、告警关联回填、连续高频重复事件动态折叠与明细展开 API（`/api/timeline`, `/api/timeline/:id`, `/api/ip-profiles/:ip/timeline`）。
- **涉及文件**：`internal/timeline/service.go`, `internal/timeline/timeline_test.go`, `internal/api/timeline_handlers.go`, `internal/event/service.go`, `internal/api/server.go`, `cmd/nettrap/main.go`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 全部 PASS。

## 阶段 9：告警中心及 Webhook 通知（已完成）
- **完成内容**：告警列表/聚合/详情/状态处置与处理历史 API；钉钉、飞书、通用 Webhook 渠道加密存储、多维规则过滤、SSRF 防护、异步重试队列与测试发送；日志保留期后台清理调度器。
- **涉及文件**：`internal/notify/service.go`, `internal/notify/notify_test.go`, `internal/task/scheduler.go`, `internal/api/alert_notify_handlers.go`, `internal/api/server.go`, `cmd/nettrap/main.go`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 全部 PASS。

## 阶段 10：Vue 3 管理后台全部页面（已完成）
- **完成内容**：深色 SOC 主题、首次初始化与安全登录、Dashboard、实时监控(WebSocket)、事件日志、告警中心、IP 画像与详情、行为时间线(折叠展开)、监听器管理(含证书)、检测规则、通知管理、安全检查页、系统设置页，并通过 `go:embed` 内嵌静态产物。
- **涉及文件**：`web/*`, `internal/api/static.go`, `internal/api/server.go`。
- **编译与测试**：`vue-tsc --noEmit && vite build` 零错误通过；`go build ./cmd/nettrap` 及 `go test -v ./...` 全部 PASS。

## 阶段 11：系统安全检查模块（已完成）
- **完成内容**：20 项部署环境与运行安全检查（管理绑定地址、公网暴露、监听器配置与端口冲突、运行权限、数据库与主密钥权限、Webhook 安全、管理员密码轮换、24h 登录失败、容量与 WAL 健康、出站策略、防火墙、CIDR 访问限制）、历史巡检批次查询及全链路 API 集成测试。
- **涉及文件**：`internal/security/checker.go`, `internal/security/checker_test.go`, `internal/api/security_handlers.go`, `internal/api/full_api_test.go`, `internal/api/server.go`, `cmd/nettrap/main.go`。
- **编译与测试**：`go build ./cmd/nettrap` 通过；`go test -v ./...` 全部 PASS。

## 阶段 12：Linux 与 Docker 部署构建（已完成）
- **完成内容**：完成 `CGO_ENABLED=0` 纯静态 Linux `amd64` (`bin/nettrap-linux-amd64`) 与 `arm64` (`bin/nettrap-linux-arm64`) 编译构建；交付 `scripts/install.sh`、`scripts/upgrade.sh`、`scripts/uninstall.sh`（默认保留数据与配置，LF 换行）、`deploy/systemd/nettrap.service`、多阶段 `Dockerfile`、`docker-compose.yml` 及 `README.md`。
- **涉及文件**：`scripts/install.sh`, `scripts/upgrade.sh`, `scripts/uninstall.sh`, `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `README.md`, `bin/nettrap-linux-amd64`, `bin/nettrap-linux-arm64`。
- **编译与测试**：`ELF Header: 127,69,76,70` 校验通过；`go test -count=1 ./...` 全量无缓存测试 100% PASS。
