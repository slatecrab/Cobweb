# Cobweb 蛛网 · 分布式内网蜜罐与安全威胁监测平台

**Cobweb（中文名：蛛网）** 是一款支持家庭局域网（Homelab / NAS / 软路由）与办公/服务器内网的轻量级、零外部中间件依赖的**分布式主动诱捕与安全监测平台**。

系统采用 **中心分析服务端（`nettrap-server`）+ 分布式轻量诱捕探针（`nettrap-probe`）** 双端物理分离架构，基于纯静态 Go（`CGO_ENABLED=0`）+ Vue 3 + SQLite 构建，单文件零依赖部署，全面支持 **Linux (`x86_64` / `ARM64`)** 以及 **Windows 全系列（`Win10`、`Win11`、`Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025`）** 原生运行及开机自启动服务化托管。

---

## 目录

- [一、核心架构与功能特性](#一核心架构与功能特性)
- [二、系统兼容矩阵](#二系统兼容矩阵)
- [三、快速开始（部署与运行）](#三快速开始部署与运行)
  - [3.1 部署中心服务端 Server](#31-部署中心服务端-server)
  - [3.2 部署内网诱捕探针 Probe（Web 一键打包 vs 命令行直连）](#32-部署内网诱捕探针-probeweb-一键打包-vs-命令行直连)
  - [3.3 Docker Compose 容器化部署](#33-docker-compose-容器化部署)
- [四、Web 安全运营中心使用指南](#四web-安全运营中心使用指南)
- [五、命令行参数（CLI）与环境变量全集](#五命令行参数cli与环境变量全集)
- [六、架构设计与二次开发指南](#六架构设计与二次开发指南)
  - [6.1 目录结构说明](#61-目录结构说明)
  - [6.2 从源码编译与构建](#62-从源码编译与构建)
  - [6.3 如何扩展新的协议模拟器](#63-如何扩展新的协议模拟器)
  - [6.4 高并发百万级 SQLite 防卡死设计](#64-高并发百万级-sqlite-防卡死设计)
  - [6.5 Windows Server 2012 兼容原理](#65-windows-server-2012-兼容原理)
- [七、生产环境安全基线与常见问题排查](#七生产环境安全基线与常见问题排查)

---

## 一、核心架构与功能特性

```text
                       ┌──────────────────────────────────────────────────────────┐
                       │         Cobweb 蛛网中心服务端 (nettrap-server)            │
                       │  • Web 控制台 (:8090, HTTP/HTTPS 同端口双栈, 默认 0.0.0.0) │
                       │  • 探针加密中心 (:50006, TLS 1.2+ 证书指纹钉扎防劫持)       │
                       │  • 全网日志/告警汇聚库 + 跨探针 IP 画像 + 动态风险评分      │
                       │  • 探针失联监测 + 钉钉 / 飞书 / 自定义 Webhook 签名推送    │
                       └───────────────▲──────────────────────────▲───────────────┘
                                       │ TLS 50006 (SHA-256 Pin)  │ TLS 50006 (SHA-256 Pin)
                                       │ 心跳 + 断点续传 + 白名单同步 │ 心跳 + 断点续传 + 远程控端口
                  ┌────────────────────┴───────┐          ┌───────┴────────────────────┐
                  │  办公网探针 (nettrap-probe) │          │ 域控/生产区探针 (nettrap-probe)│
                  │  Windows 10/11/2012~2025   │          │ Linux x86_64 / ARM64       │
                  │  • 21/80/443/445/3389/...  │          │ • 21/22/80/1433/6379/8848  │
                  │  • 本地 SQLite 独立落盘防丢  │          │ • 本地 SQLite 独立落盘防丢  │
                  └────────────────────────────┘          └────────────────────────────┘
```

### 1.1 控制面与诱捕面彻底分离 + 双端持久化
- **中心服务端 (`nettrap-server`)**：仅开启 Web 安全运营界面（默认 `0.0.0.0:8090`）与探针通信端口（`0.0.0.0:50006`），不在管理服务器开启任何蜜罐诱捕端口，杜绝诱捕流量冲击管理主机。
- **独立诱捕探针 (`nettrap-probe`)**：纯后台轻量进程（无 Web 界面），本地独立维护 SQLite 数据库存储捕获的事件与告警，并通过 `50006` 加密通道批量同步至 Server；即使中心网络短暂中断，探针本地照常诱捕落盘，网络恢复后基于 `synced=0` 偏索引断点续传，零数据丢失。

### 1.2 11 个默认端口、9 类常见内网协议低交互模拟
| 默认端口 | 模拟服务 | 协议采集深度与检测能力 |
|---|---|---|
| `21` | **FTP** | 仿真 Banner，捕获 `USER`/`PASS` 暴力破解尝试（自动脱敏口令，禁止明文落库）与文件探测命令 |
| `22` | **SSH** | 仿真 OpenSSH 协议握手，提取客户端 SSH 版本指纹、爆破用户名序列、认证频次与畸形包 |
| `80` / `8080` | **HTTP** | 内置仿真系统管理员登录单页（支持 Web 后台上传自定义单个 `.html` 诱饵页热同步），采集方法/URI/UA/Headers、捕获表单爆破账号并脱敏口令、识别敏感目录扫描与目录穿越 |
| `443` / `8443` | **HTTPS** | 同支持内置仿真登录页与管理端自定义 `.html` 单页上传，自动签发或自定义 TLS 证书，额外提取 TLS 握手版本与客户端 **SNI** 域名特征 |
| `445` | **SMB** | 识别 SMBv1/v2/v3 Negotiate 探测特征（如永恒之蓝/内网共享枚举扫描），不提供真实共享 |
| `1433` | **MSSQL** | 解析 TDS Pre-Login 探测报文与数据库服务枚举行为 |
| `3389` | **RDP** | 解析 X.224 / CredSSP 远程桌面连接请求与客户端 Cookie/主机名特征 |
| `6379` | **Redis** | 兼容 RESP 协议，捕获 `AUTH`、`INFO` 及高危入侵指令（`CONFIG SET`、`SLAVEOF`、`REPLICAOF`、`MODULE LOAD`、`EVAL`、`FLUSHALL`） |
| `8848` | **Nacos** | 模拟 Nacos 注册/配置中心接口响应，精准识别 `/nacos/v1/auth/users`、配置未授权读取等专项漏洞探测 |

> **绝对安全边界**：所有协议模拟器均为纯内存状态机，**绝不执行任何外部输入命令/代码、不提供真实登录、不读写宿主机业务文件、不向内网发起任何主动连接**，并内置单监听总并发上限、单 IP 并发上限、请求体截断与会话超时硬限制。

### 1.3 50006 零配置自动 TLS + 证书指纹钉扎（防中间人劫持）& Web 一键 HTTPS
- Server 首次启动自动生成 **10 年期 ECDSA P-256 自签名证书** 与 **192 位高熵随机主密钥 (`cwb_...`)**。
- 在 Web 后台一键打包下载探针或生成启动命令时，自动将独立节点凭证（`ntk_...`，服务端仅存 SHA-256 哈希，支持单节点秒级吊销）与 **Server 证书 SHA-256 指纹 (`sha256:...`)** 注入探针，探针握手时逐字节核对对端证书指纹，彻底免疫内网 ARP 欺骗与中间人劫持。
- Web 管理端口 `:8090` 内置首字节协议识别器（`DualTLSListener`），支持在 **「系统设置」** 中**零停机一键开启强制 HTTPS**（无需重启进程，`http://` 自动跳转 `https://`），并严格执行 CSRF Token 校验与 WebSocket 同源（`Origin == Host`）防护。

### 1.4 滑动窗口行为引擎、跨探针 IP 画像与动态风险评分
- **9 类内置检测规则 + 自定义 JSON 规则**：支持多端口扫描、多服务连续探测、单端口高频连接、HTTP 高频/敏感路径扫描、高频口令爆破、异常协议交互、Redis 高危指令、多源分布式扫描及自定义规则，实时下发全网探针。
- **内网可信 IP / 运维漏扫白名单**：支持录入企业自有漏扫器（绿盟/Nessus/安恒）、Zabbix 监控或跳板机 IP/CIDR 网段，可选 **`仅记 INFO 日志（不加风险分、不发告警）`** 或 **`完全忽略（不写库不告警）`**，通过 `50006` 自动下发全网探针，彻底告别内网例行扫描告警刷屏。
- **动态时间衰减风险评分**：采用半衰期指数衰减模型 $S(t) = S_0 \cdot 2^{-\Delta t / T_{1/2}}$，攻击停止后风险分随时间自然回落，持续横向探测则快速累加升级为 `CRITICAL`。
- **攻击行为折叠时间线**：将同一攻击源连续高频重复探测自动折叠展示，清晰还原从“存活探测 -> 端口枚举 -> 漏洞路径扫描 -> 凭据爆破”的完整攻击链。

### 1.5 探针失联监测与 8 大全场景安全推送渠道（覆盖家庭个人与团队）
- 原生内置 **8 类主流通知渠道**，全面覆盖家庭 NAS / 极客玩家与运维团队：
  1. **Bark（iOS 苹果手机极速推送）**：支持官方 `api.day.app` 与自建服务，支持 `timeSensitive` 时效通知与 `critical` 突破静音强制警报响铃。
  2. **Telegram Bot**：支持个人/群组/超级群话题推送，内置自定义反代 API 地址与 `http/socks5` 代理配置，国内软路由环境即配即通。
  3. **ntfy（开源手机推送）**：支持官方 `ntfy.sh` 或家庭 NAS 自建服务，支持私有主题 `tk_` 令牌与 Basic 认证。
  4. **Gotify（NAS 自托管推送）**：原生支持 Markdown 消息卡片与告警等级动态优先级映射，自动兼容内网私有地址。
  5. **SMTP 邮件推送**：内置 QQ、163、126、Gmail、Outlook 一键预设，兼容 `465 SSL` 与 `587 STARTTLS` 及 `AUTH LOGIN/PLAIN` 认证，发送深色 HTML 告警卡片。
  6. **钉钉群机器人（DingTalk）**：支持 HMAC-SHA256 加签与 Markdown 消息。
  7. **飞书群机器人（Feishu）**：支持红色警示互动卡片与签名校验。
  8. **通用 HTTP Webhook**：携带 `X-Cobweb-Signature` HMAC-SHA256 签名，方便对接任意自动化编排系统。
- 所有渠道的 Token / 授权码 / Device Key 均采用 **AES-256-GCM 加密存储**，内置防云元数据 SSRF 保护、冷却抑制与指数退避重试队列。
- **探针离线自动告警**：一旦某台内网探针心跳超时（默认 35s）由 `online` 跳变为 `offline`，中心自动生成高危 **「探针节点失联离线告警」** 并推送至钉钉/飞书/Webhook（含 10 分钟冷却防抖），第一时间发现机器断网、死机或探针被攻击者恶意停止。

---

## 二、系统兼容矩阵

| 组件 | 平台架构 | 支持操作系统版本 | 服务化开机自启机制 |
|---|---|---|---|
| `nettrap-server`<br>`nettrap-probe` | **Windows x64** (`windows-amd64`) | **Windows 10、Windows 11**<br>**Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025** | 原生 Windows SCM 系统服务 (`sc.exe` + `Tcpip` 依赖 + 崩溃 5s 自动重启) |
| `nettrap-server`<br>`nettrap-probe` | **Linux x86_64** (`linux-amd64`) | Ubuntu 20.04/22.04/24.04、Debian 11/12/13、Rocky/AlmaLinux 8/9、CentOS 7+ | `systemd` 守护单元 (`Restart=always` + `CAP_NET_BIND_SERVICE`) |
| `nettrap-server`<br>`nettrap-probe` | **Linux ARM64** (`linux-arm64`) | 鲲鹏 / 飞腾 / AWS Graviton / 树莓派 ARM64 Linux 发行版 | `systemd` 守护单元 (`Restart=always` + `CAP_NET_BIND_SERVICE`) |

---

## 三、快速开始（部署与运行）

### 3.1 部署中心服务端 Server

#### 场景 A：Linux 服务器部署（默认打印启动日志后自动后台运行，断开 SSH 不退出）
```bash
chmod +x ./bin/nettrap-server-linux-amd64

# 1. 直接命令行启动：输出启动日志后自动脱离终端转入后台守护 (日志自动轮转写入 ./logs/cobweb-server.log)
./bin/nettrap-server-linux-amd64 -web 0.0.0.0:8090 -hub 0.0.0.0:50006

# 2. 停止 / 查看运行状态 / 重启后台服务
./bin/nettrap-server-linux-amd64 stop
./bin/nettrap-server-linux-amd64 status
./bin/nettrap-server-linux-amd64 restart

# 3. 如需机器重启后也自动拉起，可注册为 systemd 开机自启服务
sudo ./bin/nettrap-server-linux-amd64 -web 0.0.0.0:8090 -hub 0.0.0.0:50006 -install-service
```

#### 场景 B：Windows 服务器部署（Win10 / Win11 / Server 2012 ~ 2025）
```powershell
# 1. 前台控制台模式直接启动
.\bin\nettrap-server.exe -web 0.0.0.0:8090 -hub 0.0.0.0:50006

# 2. 注册为开机自启 Windows 系统服务（请以【管理员身份】打开 PowerShell 或 CMD）
.\bin\nettrap-server.exe -web 0.0.0.0:8090 -hub 0.0.0.0:50006 -install-service

# 3. 停止并卸载 Windows 系统服务
.\bin\nettrap-server.exe -uninstall-service
```

启动后使用浏览器访问 `http://<服务端IP>:8090`，首次访问将进入 **Cobweb 蛛网管理员初始化页面**（强制无默认密码，需创建至少 8 位且含字母与数字的管理员口令）。

---

### 3.2 部署内网诱捕探针 Probe（Web 一键打包 vs 命令行直连）

> **前提**：请确保服务端防火墙/安全组已对内网探针放行 **`TCP 50006`** 端口。

#### 方式一（强烈推荐）：Web 控制台一键定制并打包下载
1. 登录 Web 控制台 -> 点击左侧导航 **「探针节点看板 (`/probes`)」** -> 点击右上角 **「+ 生成并下载探针」**。
2. 在弹窗中选择目标系统（**Windows x64 `.zip`** / **Linux x86_64 `.tar.gz`** / **Linux ARM64 `.tar.gz`**），确认回连地址 `ServerIP:50006`、填写探针名称与所属防区（如 `办公网-VLAN10`），并在表格中按需启停或修改诱捕端口（例如 Linux 主机若自身使用 22 端口，可关闭探针的 22 端口或改宿主机 SSH 端口）。
3. 点击下载并解压到目标内网主机（包内 `probe.yaml` 已自动写入独立 `ntk_` 密钥与服务端 TLS `sha256` 指纹）：
   - **Windows 主机**：
     - 临时测试运行：双击 `start-probe.bat`
     - 注册开机自启后台服务（重启自动恢复）：右键 `install-service.bat` -> **【以管理员身份运行】**
   - **Linux 主机**：
     ```bash
     tar -xzf nettrap-probe-linux-amd64.tar.gz && cd nettrap-probe
     # 直接启动：打印完启动与注册日志后自动转入后台运行（断开 SSH 会话不会掉线）
     ./nettrap-probe
     # 停止探针 / 查看状态 / 重启探针:
     ./nettrap-probe stop
     ./nettrap-probe status
     ./nettrap-probe restart
     # 如需机器断电重启后自动恢复，注册 systemd 服务:
     sudo ./install-service.sh
     ```

#### 方式二：单文件下载 + 纯命令行传参启动
在「生成并下载探针」弹窗切到 **「方式二：单文件下载 + 命令行传参启动」**，点击签发专属 Token 后直接复制生成的命令执行：

```powershell
# Windows 命令行自定义端口并直接安装为开机自启系统服务（管理员权限）
.\nettrap-probe.exe -server 192.168.1.10:50006 -token "ntk_xxx" -tls-pin "sha256:xxx" `
  -name "财务区探针-01" -region "VLAN20" `
  -ports "21:ftp,80:http,443:https,445:smb,1433:mssql,3389:rdp,6379:redis,8080:http,8848:nacos" `
  -install-service
```

```bash
# Linux 命令行落盘保存配置（0600 权限，避免 ps aux 暴露凭证）并安装 systemd 自启服务
chmod +x ./nettrap-probe-linux-amd64
sudo COBWEB_PROBE_TOKEN="ntk_xxx" ./nettrap-probe-linux-amd64 \
  -server 192.168.1.10:50006 -tls-pin "sha256:xxx" -name "生产区探针-01" -region "Prod" -install-service
```

---

### 3.3 Docker Compose 容器化部署

```bash
# 一键编译镜像并启动 cobweb-server (:8090 + TLS :50006) 与示例探针 cobweb-probe-01
docker compose up -d --build

# 查看运行状态与日志
docker compose ps
docker compose logs -f cobweb-server
```

---

## 四、Web 安全运营中心使用指南

| 功能模块 | 路径 | 主要能力与操作说明 |
|---|---|---|
| **全局视图看板** | `/dashboard` | 全网诱捕总事件、未处理告警、高危 IP 数、在线探针数，支持顶部下拉框切换「全网汇总」或「单探针视图」，展示 24h 趋势、Top 攻击源 IP、Top 被探端口与服务分布。 |
| **探针节点看板** | `/probes` | 卡片/表格双模式查看各探针在线状态、内存/本地库大小、事件与告警对比图；支持 **一键打包下载探针**、**签发/吊销探针 Token** 及查看单探针详情。 |
| **实时监控** | `/monitor` | 基于同源认证 WebSocket 实时滚动展示最新捕获的协议探测流与告警流，支持一键暂停/恢复盯屏。 |
| **事件日志** | `/events` | 支持按 **探针节点**、**来源 IP**、端口、服务、事件类型、等级、关键词、时间范围组合检索，提供 8 维度动态切换聚合图与 **CSV / JSON 报表导出**。 |
| **告警中心** | `/alerts` | 汇聚全探针攻击告警与探针离线告警，支持查看关联原始日志与时间线、流转状态（未处理/处理中/已处理/已忽略）、填写研判备注及 **导出 CSV 报表**。 |
| **IP 行为画像** | `/ip-profiles` | 自动汇总每个攻击源跨探针访问过的节点数、端口集、服务集、认证尝试数、智能行为标签及风险分构成明细（支持人工打标）。 |
| **行为时间线** | `/timeline` | 按攻击源还原完整探测轨迹，支持自动折叠连续重复扫描噪音。 |
| **探针监听端口** | `/listeners` | 按探针筛选并远程控制各探针监听端口启停/增删/Banner 定制；支持 **上传自定义 HTTP/HTTPS 单页 HTML 诱捕页**（全局下发或单端口独立配置、无脚本沙箱预览、一键恢复默认仿真管理员登录页）。 |
| **规则与白名单** | `/rules` | 管理 9 条内置滑动窗口规则与自定义规则；切换至 **「可信 IP / 运维漏扫白名单」** 页签可配置漏扫/监控白名单（`仅记日志` 或 `完全忽略`）。 |
| **通知管理** | `/notifications` | 配置钉钉、飞书、自定义 Webhook 机器人与触发等级过滤规则，支持一键发送测试消息、查看投递日志与手动重试。 |
| **安全检查** | `/security` | 内置 20 项部署环境安全基线自检（管理面暴露、50006 密钥与 TLS 状态、文件权限、口令轮换、SQLite 健康与水位、防火墙状态等）及历史记录对比。 |
| **系统设置** | `/settings` | **一键开启 Web 强制 HTTPS**、开关探针离线自动告警、调整日志保留期与风险半衰期、在线一致性备份（`VACUUM INTO`）与校验恢复、修改密码与会话强制下线、查阅操作审计日志。 |

---

## 五、命令行参数（CLI）与环境变量全集

### 5.1 服务端 `nettrap-server` 参数
| 参数 | 示例 | 说明 |
|---|---|---|
| `-config` | `-config ./server.yaml` | 指定配置文件路径（留空自动查找同目录 `server.yaml` 或 `/etc/nettrap/server.yaml`） |
| `-web` | `-web 0.0.0.0:8090` | 快捷指定 Web 管理控制台监听 `IP:Port` |
| `-bind` / `-port` | `-bind 0.0.0.0 -port 8090` | 分别指定 Web 绑定 IP 与端口 |
| `-https` | `-https` | 启动即开启 Web 管理控制台强制 HTTPS（`http://` 自动跳转 `https://`） |
| `-hub` | `-hub 0.0.0.0:50006` | 快捷指定探针心跳与数据汇聚监听 `IP:Port` |
| `-no-hub-tls` | `-no-hub-tls` | 关闭 `50006` 端口 TLS 加密、降级为明文 HTTP（仅限排障调试） |
| `-data-dir` | `-data-dir D:\cobweb-data` | 指定 SQLite 数据库、备份、证书与主密钥存储目录 |
| `-binaries-dir` | `-binaries-dir ./bin` | 指定供网页端一键打包下载的预编译探针二进制所在目录 |
| `-save-config` | `-save-config` | 将当前命令行参数以 `0600` 权限持久化保存至 `server.yaml` |
| `-install-service` | `-install-service` | 注册并启动开机自启系统服务（Windows SCM `NetTrapServer` / Linux `systemd` `nettrap-server`） |
| `-uninstall-service` | `-uninstall-service` | 停止并卸载系统服务 |
| `-version` | `-version` | 输出版本、系统架构与编译器信息 |

### 5.2 探针端 `nettrap-probe` 参数
| 参数 | 示例 | 说明 |
|---|---|---|
| `-config` | `-config ./probe.yaml` | 指定配置文件路径（留空自动检测程序同目录 `probe.yaml`） |
| `-server` | `-server 10.0.0.10:50006` | 中心服务端通信地址 `IP:50006` |
| `-token` | `-token "ntk_..."` | 探针接入凭证（也可通过环境变量 `COBWEB_PROBE_TOKEN` 传入） |
| `-tls-pin` | `-tls-pin "sha256:..."` | 服务端 `50006` 证书 SHA-256 指纹（自动开启 TLS 并防中间人劫持） |
| `-tls` / `-tls-skip-verify` | `-tls -tls-skip-verify` | 开启 TLS 但跳过指纹核对（仅用于容器或临时内网测试环境） |
| `-id` / `-name` | `-name "域控旁路探针"` | 自定义探针唯一 ID 与展示名称（留空自动生成持久化 ID 并取主机名） |
| `-region` | `-region "核心服务器区"` | 探针所属防区/VLAN 标签 |
| `-ip` | `-ip 10.20.1.50` | 显式指定上报给服务端的本机内网 IP |
| `-bind` | `-bind 0.0.0.0` | 诱捕端口默认绑定网卡地址 |
| `-ports` | `-ports "21:ftp,80:http,6379:redis,8848:nacos"` | 命令行自定义监听端口与协议列表（支持 `ftp/ssh/http/https/smb/mssql/rdp/redis/nacos`） |
| `-html` | `-html ./custom-login.html` | 独立运行探针时加载本地单个 `.html` 页面作为 HTTP/HTTPS 诱捕页（上限 `512 KB`） |
| `-data-dir` | `-data-dir ./probe-data` | 本地 SQLite 日志/告警库与自签名证书目录 |
| `-save-config` | `-save-config` | 将命令行参数安全写入本地 `probe.yaml`（权限 `0600`） |
| `-install-service` | `-install-service` | 保存配置并注册开机自启服务（Windows `NetTrapProbe` / Linux `nettrap-probe`） |
| `-uninstall-service` | `-uninstall-service` | 停止并卸载探针系统服务 |

---

## 六、架构设计与二次开发指南

### 6.1 目录结构说明
```text
├── cmd/
│   ├── nettrap-server/      # 中心管理服务端入口 (Web :8090 + Probe Hub :50006)
│   ├── nettrap-probe/       # 独立诱捕探针入口 (多协议监听 + 本地存储 + 加密上报)
│   ├── pepatch/             # Windows PE 头兼容补丁工具 (修补 OS/Subsystem 为 NT 6.2)
│   └── nettrap/             # 单机一体兼容入口
├── internal/
│   ├── alert/               # 告警创建、指纹冷却聚合、状态流转与防注入 CSV 导出
│   ├── api/                 # RESTful 路由、CSRF/ACL/HTTPS 中间件及前端静态资源嵌入 (webdist)
│   ├── auth/                # bcrypt 口令哈希、防爆破锁定与多会话管理
│   ├── config/              # YAML 配置加载、环境变量覆盖、分角色校验与落盘
│   ├── crypto/              # AES-256-GCM 密钥箱、ECDSA 自签名证书与指纹、HTTP/HTTPS 双栈监听器
│   ├── detector/            # 滑动时间窗口扫描识别与自定义规则匹配引擎
│   ├── event/               # 异步有界批量入库队列、白名单前置过滤、延迟关联分页与聚合查询
│   ├── listener/            # 独立 Goroutine 生命周期监听器管理、连接限流与远程指令执行
│   ├── model/               # 全局核心领域模型定义
│   ├── notify/              # 钉钉/飞书/Webhook 签名推送队列、指数退避重试与 SSRF 防护
│   ├── probe/               # 50006 服务端 Hub、探针 Agent、离线巡检告警及 .zip/.tar.gz 动态打包器
│   ├── profile/             # 跨探针攻击源 IP 行为画像与自动标签引擎
│   ├── protocol/            # FTP/SSH/HTTP(S)/SMB/MSSQL/RDP/Redis/Nacos 低交互协议模拟器
│   ├── risk/                # 半衰期指数衰减动态风险评分引擎
│   ├── security/            # 20 项运行环境安全基线检查器
│   ├── service/             # Windows SCM 原生服务控制封装与 Linux systemd 服务安装器
│   ├── storage/             # SQLite WAL 读写分离连接池、自动迁移 (v1~v4)、在线备份恢复与分块清理
│   ├── task/                # 定时日志清理、水位滚动淘汰与风险衰减调度器
│   ├── timeline/            # 攻击行为时间线构建与连续重复探测折叠器
│   ├── whitelist/           # 可信 IP/CIDR 内存前缀匹配与持久化管理
│   └── ws/                  # 同源校验实时 WebSocket 广播中心
├── web/                     # Vue 3 + TypeScript + Vite + Element Plus + ECharts 深色 SOC 前端
├── configs/                 # Server 与 Probe 配置模板
├── deploy/systemd/          # Linux systemd 最小权限加固服务单元模板
└── scripts/                 # Linux 安装 (install.sh)、平滑升级 (upgrade.sh)、卸载 (uninstall.sh) 脚本
```

### 6.2 从源码编译与构建
环境要求：**Go 1.24+**（纯 Go SQLite 驱动 `modernc.org/sqlite`，全程 `CGO_ENABLED=0`，无需安装 GCC）与 **Node.js 20+**。

```bash
# 1. 构建前端（启用路由懒加载与 ECharts / Element Plus 独立拆包，输出至 internal/api/webdist）
cd web
npm install
npm run build
cd ..

# 2. 编译全平台服务端与探针二进制（自动将探针放入 bin/ 供服务端 Web 页面一键打包下载）
make build-all-platforms

# 3. 执行全量单元测试与集成测试
go test -v -count=1 ./...
```

本地前后端分离热重载联调：
```powershell
# 终端 1：启动后端 Server
go run ./cmd/nettrap-server -config ./configs/server.local.yaml
# 终端 2：启动本地 Probe
go run ./cmd/nettrap-probe -config ./configs/probe.local.yaml -tls-skip-verify
# 终端 3：启动前端 Vite 开发服务器 (http://localhost:5173，自动代理 /api 与 WebSocket 至 :8090)
cd web; npm run dev
```

### 6.3 如何扩展新的协议模拟器
1. 在 `internal/protocol/` 下新建协议处理文件（如 `mysql.go`），实现 `Handler` 接口：`Handle(ctx context.Context, conn net.Conn, meta HandlerMeta, emit EventSink)`。
2. 严格遵守低交互准则：设置读写截止时间（`conn.SetDeadline`）、使用 `io.LimitReader` 限制单次读取字节数、对凭据字段调用 `crypto.RedactSecretSummary()` 脱敏后调用 `emit(&model.Event{...})`。
3. 在 `internal/listener/manager.go` 的 `SupportedProtocols` 与 `dispatchProtocol` 中注册协议名称即可在 Web 界面和 `-ports` 参数中直接使用。

### 6.4 高并发百万级 SQLite 防卡死设计
针对端口全网扫描洪峰与长期运行千万级累积数据，存储层实施了 5 层优化：
1. **WAL 读写分离 + 内存映射加速**：独立 `WriteDB`（单连接串行事务写）与多连接并发 `ReadDB`，开启 `journal_mode=WAL`、`synchronous=NORMAL`、`mmap_size=256MB`、`cache_size=64MB`。
2. **微批合并写入**：`event.Service` 通过 `16384` 容量内存队列按 `400 条 / 150ms` 合并为单事务预编译批量插入，磁盘 IOPS 降低两个数量级。
3. **O(1) 物化计数表**：通过 `stats_counters` 与 `hourly_metrics` 在写入事务内原子维护全局及分探针计数，彻底消除海量表 `SELECT COUNT(1)` 全表扫描卡顿。
4. **`rowid` 延迟关联分页（Deferred Join）**：深分页查询先在窄索引中定位 `rowid`，再回表读取完整 JSON 列，百万行级翻页耗时稳定在毫秒级。
5. **小事务分块删除（`DeleteInChunks`）与行数水位上限（`max_events_rows`）**：过期清理与超水位淘汰每次仅删除 `2500` 行并短暂让出写锁，绝不阻塞实时入库与前端查询。

### 6.5 Windows Server 2012 兼容原理
现代 Go 工具链（Go 1.21+）链接生成的 Windows PE 可执行文件默认在 `IMAGE_OPTIONAL_HEADER` 中写入 `MajorOperatingSystemVersion = 10.0` 与 `MajorSubsystemVersion = 10.0`，导致 Windows Server 2012（内核 `NT 6.2`）/ 2012 R2（`NT 6.3`）加载器报错“不是有效的 Win32 应用程序”。本项目构建流程通过 `cmd/pepatch` 自动将该版本标记修补为 `6.2` 并清零校验和，同时通过 `golang.org/x/sys/windows/svc` 实现标准 Windows SCM 服务控制握手与开机工作目录自动归位（`PrepareServiceWorkingDir`），确保从 Windows Server 2012 到 Windows 11 / Server 2025 全系稳定运行。

---

## 七、生产环境安全基线与常见问题排查

1. **Linux 下探针监听 `21/22/80/443/445` 提示 `Permission Denied`？**
   - Linux 下 `<1024` 端口需要 `CAP_NET_BIND_SERVICE` 能力。使用包内 `sudo ./install-service.sh` 或 `scripts/install.sh probe` 会自动执行 `setcap 'cap_net_bind_service=+ep'`；手工运行时可执行 `sudo setcap 'cap_net_bind_service=+ep' ./nettrap-probe`。
2. **Linux 主机开启 22 端口蜜罐提示 `Port Conflict`（端口冲突）？**
   - 说明宿主机自身的 OpenSSH 正在占用 `22` 端口。可在下载探针前在网页向导中将 `22` 端口开关关闭，或先将宿主机真实管理 SSH 迁移至高位端口（如 `52222`）后再启用 `22` 端口 SSH 蜜罐。
3. **开启「Web 控制台强制 HTTPS」后浏览器提示“连接不是私密连接”？**
   - 属于自签名证书的正常浏览器提示（点击“高级 -> 继续前往”即可加密访问）；如需消除浏览器提示，可在 `server.yaml` 中配置企业内部 CA 或公信机构签发的 `tls_cert_file` 与 `tls_key_file`。
4. **钉钉 / 飞书机器人测试发送失败（提示 SSRF 拦截或签名不匹配）？**
   - 若使用的是内网私有化部署的即时通讯网关（如内网 Mattermost/企微代理），需在 `server.yaml` 中将网关域名加入 `security.webhook_allowed_hosts`（或开启 `webhook_allow_private_network: true`）；钉钉/飞书群机器人建议勾选“加签”安全设置并将 `SEC...` 密钥填入渠道配置。
