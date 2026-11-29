# Cobweb 蛛网 · 分布式蜜罐与安全威胁监测平台

[English](./README.md) | **简体中文**

**Cobweb（中文名：蛛网）** 是一款支持家庭局域网（Homelab / NAS / 软路由）与办公/服务器内网的轻量级、零外部中间件依赖的**分布式主动诱捕与安全监测平台**。

系统采用 **中心分析服务端（`nettrap-server`）+ 分布式轻量诱捕探针（`nettrap-probe`）** 双端物理分离架构，基于纯静态 Go（`CGO_ENABLED=0`）+ Vue 3 + SQLite 构建，单文件零依赖部署，原生支持**中英文双语界面（自动识别浏览器语言，无语言或非中文环境默认英文）**，全面兼容 **Linux (`x86_64` / `ARM64`)** 与 **Windows 全系列（`Win10`、`Win11`、`Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025`）**。

---

## 一、核心特性速览

1. **控制面与诱捕面物理分离 + Linux 自动后台守护**：
   - 中心服务端（`:8090` Web + `:50006` 探针加密中心）不开启任何诱捕端口；探针端纯后台运行并自带本地 SQLite 断网续传队列。
   - Linux 端启动时先在当前终端实时输出端口绑定与注册日志，就绪后自动通过 `setsid()` 转入后台守护（断开 SSH 会话不掉线，日志按 `20MB × 3` 自动轮转），原生支持 `./二进制 stop | status | restart` 命令。
2. **浏览器语言自动适配（默认英文）**：
   - 自动检测浏览器首选语言：中文浏览器自动显示**简体中文**，英文、其他语种或无语言标识环境默认显示 **English**，同时支持顶栏与设置页一键切换。
3. **14 个默认诱捕端口、12 类低交互协议 + 自定义单页 HTML 诱饵**：
   - 覆盖 `FTP (21)`、`SSH (22)`、`HTTP (80/8080)`、`HTTPS (443/8443)`、`SMB (445)`、`MSSQL (1433)`、`Oracle (1521)`、`MySQL (3306)`、`RDP (3389)`、`PostgreSQL (5432)`、`Redis (6379)`、`Nacos (8848)`。
   - **HTTP / HTTPS 单页 HTML 支持**：默认内置自适应中英文的**仿真系统管理控制台登录页**；管理端可在 **「探针监听端口 (`/listeners`)」** 上传自定义单个 `.html` 页面（`<= 512 KB`，支持全网默认或单端口独立覆盖、无脚本 `<iframe sandbox="">` 预览、一键恢复默认）。
   - **探针端纵深安全隔离**：纯内存字节响应（零磁盘路径映射，彻底免疫目录穿越）、零服务端模板执行（免疫 SSTI/RCE）、请求头/包体/写超时硬限制（防慢速连接与零窗口挂死）、表单与 JSON 登录密码自动脱敏（`[REDACTED len=N]`）。
4. **50006 自动 TLS + 证书指纹钉扎（防中间人劫持）& Web 一键 HTTPS**：
   - 服务端首次启动自动生成 10 年期 ECDSA 证书与 192 位高熵密钥；网页一键打包下载探针时自动注入独立 Token（`ntk_...`）与证书 SHA-256 指纹。
5. **可信扫描白名单 + 8 大告警推送渠道 + 探针离线监测**：
   - 支持 IP/CIDR 白名单（`仅记 INFO 日志` 或 `完全忽略`），以及 **Bark (iOS)、Telegram Bot（含反代与代理）、ntfy、Gotify、SMTP 邮件、钉钉、飞书、通用 Webhook** 共 8 种加密推送渠道。

---

## 二、快速启动命令

### 2.1 Linux 服务端与探针
```bash
# 启动中心服务端（打印启动日志后自动转入后台，断开 SSH 不退出）
chmod +x ./bin/nettrap-server-linux-amd64
./bin/nettrap-server-linux-amd64 -web 0.0.0.0:8090 -hub 0.0.0.0:50006

# 停止 / 查看状态 / 重启服务端
./bin/nettrap-server-linux-amd64 stop
./bin/nettrap-server-linux-amd64 status
./bin/nettrap-server-linux-amd64 restart

# 启动探针（推荐在 Web 控制台「探针节点看板」一键生成自带配置与指纹的 .tar.gz 包）
./nettrap-probe
./nettrap-probe stop
```

### 2.2 Windows 服务端与探针（Win10 / Win11 / Server 2012 ~ 2025）
```powershell
# 控制台运行或注册开机自启 Windows 系统服务（管理员权限）
.\bin\nettrap-server.exe -web 0.0.0.0:8090 -hub 0.0.0.0:50006 -install-service

# 卸载系统服务
.\bin\nettrap-server.exe -uninstall-service
```

完整架构说明、CLI 参数表、开发扩展指南与排障手册请参见主文档 [README.md (English)](./README.md)。
