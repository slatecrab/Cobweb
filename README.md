# Cobweb · Distributed Honeypot & Threat Monitoring Platform

**English** | [简体中文](./README.zh-CN.md)

**Cobweb** (Chinese name: **蛛网**) is a lightweight, zero-external-dependency **distributed deception (honeypot) and active threat monitoring platform** designed for both personal/home networks (Homelab, NAS, OpenWrt routers) and server/office LANs.

Built with pure static Go (`CGO_ENABLED=0`), Vue 3, and embedded SQLite, Cobweb physically separates the **Central Security Operations Server (`nettrap-server`)** from **Lightweight Deception Probes (`nettrap-probe`)**. Every component ships as a single self-contained binary supporting **Linux (`x86_64`, `ARM64`)** and **Windows (`Windows 10`, `Windows 11`, `Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025`)** with native service auto-start on boot.

---

## Table of Contents

- [1. Architecture & Key Capabilities](#1-architecture--key-capabilities)
- [2. OS & Architecture Compatibility](#2-os--architecture-compatibility)
- [3. Quick Start (Deployment & Operations)](#3-quick-start-deployment--operations)
  - [3.1 Deploy Central Server (`nettrap-server`)](#31-deploy-central-server-nettrap-server)
  - [3.2 Deploy Deception Probes (`nettrap-probe`)](#32-deploy-deception-probes-nettrap-probe)
  - [3.3 Docker Compose Deployment](#33-docker-compose-deployment)
- [4. Web Security Operations Console Guide](#4-web-security-operations-console-guide)
- [5. CLI Flags & Environment Variables Reference](#5-cli-flags--environment-variables-reference)
- [6. Architecture & Developer Guide](#6-architecture--developer-guide)
  - [6.1 Project Layout](#61-project-layout)
  - [6.2 Building from Source](#62-building-from-source)
  - [6.3 Extending New Protocol Simulators](#63-extending-new-protocol-simulators)
  - [6.4 High-Volume Million-Row SQLite Engine](#64-high-volume-million-row-sqlite-engine)
  - [6.5 Windows Server 2012 Compatibility](#65-windows-server-2012-compatibility)
- [7. Security Baseline & Troubleshooting](#7-security-baseline--troubleshooting)

---

## 1. Architecture & Key Capabilities

```text
                       ┌──────────────────────────────────────────────────────────────┐
                       │             Cobweb Central Server (nettrap-server)           │
                       │  • Web SOC Console (:8090, HTTP/HTTPS Dual-Stack, EN / 中文)  │
                       │  • Probe Hub (:50006, Auto-TLS 1.2+ & SHA-256 Cert Pinning)  │
                       │  • Cross-Probe IP Profiling + Exponential Decay Risk Engine  │
                       │  • Offline Probe Watchdog + 8 Instant Notification Channels  │
                       └───────────────▲──────────────────────────────▲───────────────┘
                                       │ TLS 50006 (SHA-256 Pin)      │ TLS 50006 (SHA-256 Pin)
                                       │ Heartbeat + Outbox + HTML    │ Heartbeat + Outbox + Rules
                  ┌────────────────────┴────────┐            ┌────────┴────────────────────┐
                  │  LAN Probe (nettrap-probe)  │            │ Server Zone (nettrap-probe) │
                  │  Win 10/11 / Server 2012+   │            │ Linux x86_64 / ARM64        │
                  │  • 21/80/443/445/3389/...   │            │ • 21/22/80/1433/6379/8848   │
                  │  • Local SQLite Outbox DB   │            │ • Local SQLite Outbox DB    │
                  └─────────────────────────────┘            └─────────────────────────────┘
```

### 1.1 Physical Control-Plane Isolation & Dual Persistence
- **Central Server (`nettrap-server`)**: Hosts only the Web Console (`:8090`) and the encrypted Probe Hub (`:50006`). Zero honeypot ports are exposed on the management server itself.
- **Standalone Probe (`nettrap-probe`)**: Headless lightweight agent (no Web UI) with its own local SQLite outbox database. Even if the WAN/LAN link to the Central Server drops, probes continue capturing attacks locally and resume lossless batch replication (`synced=0` partial index) once reconnected.
- **Linux Auto-Daemonizing CLI**: On Linux, running `./nettrap-server-*` or `./nettrap-probe-*` streams real-time port-binding and registration logs to your terminal first, then **automatically detaches into a `setsid()` background daemon** immune to SSH disconnects (`SIGHUP`), with built-in `20 MB × 3` log rotation and `./binary stop | status | restart` lifecycle commands.
- **Adaptive Browser Localization (Default English)**: Automatically adapts to the browser's preferred language (`zh*` -> Simplified Chinese; English, other languages, or missing browser language -> **English by default**), with instant one-click switching in the UI.

### 1.2 14 Default Ports & 12 Low-Interaction Protocol Simulators
| Default Port | Simulated Service | Telemetry Depth & Deception Capabilities |
|---|---|---|
| `21` | **FTP** | Custom banner, captures `USER`/`PASS` brute-force attempts (passwords redacted before storage) and file commands |
| `22` | **SSH** | OpenSSH handshake emulation, extracts client SSH banner fingerprint, brute-force usernames, and malformed packets |
| `80` / `8080` | **HTTP** | Built-in simulated **System Management Console** login page (**supports uploading custom single-page `.html` decoys**), captures login usernames, redacts passwords, detects path scans (`/.env`, `/actuator`, `/.git`, `/phpmyadmin`) & traversal |
| `443` / `8443` | **HTTPS** | Supports custom `.html` single-page decoys + auto-generated or custom TLS certificates, extracts TLS version & client **SNI** |
| `445` | **SMB** | Fingerprints SMBv1/v2/v3 Negotiate probes (e.g., EternalBlue / lateral share enumeration) without exposing real shares |
| `1433` | **MSSQL** | Parses TDS Pre-Login packets, login attempts, and database enumeration |
| `1521` | **Oracle** | Emulates Oracle 19c Net8 / TNS Listener (`ORA-12514`), capturing `SID` / `SERVICE_NAME` enumeration, client `USER`/`PROGRAM`, and TNS command/poisoning attempts |
| `3306` | **MySQL** | Sends MySQL Protocol v10 Greeting, parses `HandshakeResponse41` (`username`, `database`, auth plugin), redacts auth scrambles, and replies with `ERR 1045 (#28000)` |
| `3389` | **RDP** | Parses X.224 / CredSSP connection requests and extracts `mstshash` username/cookie metadata |
| `5432` | **PostgreSQL** | Handles `SSLRequest` (`N`) + v3.0 `StartupMessage` (`user`, `database`, `application_name`) + MD5 challenge, redacts passwords, and returns `FATAL 28P01` |
| `6379` | **Redis** | RESP protocol state machine capturing `AUTH`, `INFO`, and high-risk exploitation commands (`CONFIG SET`, `SLAVEOF`, `REPLICAOF`, `MODULE LOAD`, `EVAL`, `FLUSHALL`) |
| `8848` | **Nacos** | Simulates Nacos registry/config endpoints, catching `/nacos/v1/auth/users` auth-bypass and config dump exploits |

### 1.3 Single-Page HTML Web Decoys & Probe Zero-Trust Isolation
- Out of the box, HTTP and HTTPS probes serve a self-contained **System Management Console** login page (defaults to English, auto-adapts to Chinese browsers, zero honeypot branding, zero external CDN requests).
- Administrators can upload a custom single `.html` decoy (`<= 512 KB`, global across all probes or overridden per port) in **Probe Listeners (`/listeners`)**, preview it safely inside a strict scriptless `<iframe sandbox="">`, and hot-sync it to probes over port `50006` without restarting.
- **Probe-Side Hardening**:
  - **100% In-Memory Serving (Zero Filesystem Mapping)**: Probes never map request URLs to local disk paths (`os.Open` / `http.FileServer` are never used), making directory traversal (`/../../`) and local file disclosure impossible.
  - **Zero Server-Side Template Execution**: Uploaded HTML is served strictly as immutable static bytes (`[]byte`), eliminating SSTI / RCE vectors.
  - **Anti-DoS Socket Bounds**: Enforces TLS handshake timeouts (`<= 8s`), bounded request headers (`16 KB` / `64` headers), bounded bodies, and explicit `SetWriteDeadline` to defeat Slowloris, Giant-Header OOM, and TCP Zero-Window tarpits.
  - **Automatic Secret Redaction**: Any submitted password in form-urlencoded or JSON login requests is redacted (`[REDACTED len=N]`) before touching disk or leaving the probe.

### 1.4 Zero-Config TLS 50006 with SHA-256 Cert Pinning & Dual-Stack Web HTTPS
- On first startup, `nettrap-server` automatically generates a **10-year ECDSA P-256 TLS certificate** and a **192-bit random master secret (`cwb_...`)**.
- One-click probe packages (`.zip` / `.tar.gz`) automatically embed a dedicated per-probe token (`ntk_...`, stored only as SHA-256 hash on the server for instant per-node revocation) and the server's **SHA-256 certificate fingerprint (`sha256:...`)**, preventing LAN ARP spoofing and MITM attacks.
- The Web port (`:8090`) runs a first-byte protocol multiplexer (`DualTLSListener`), allowing **zero-downtime Force-HTTPS toggling** in Settings alongside strict CSRF tokens and same-origin WebSocket verification (`Origin == Host`).

### 1.5 Sliding-Window Detection, Trusted Whitelist & 8 Notification Channels
- **9 Built-in Rules + Custom JSON Rules**: Detects multi-port scans, multi-service sweeps, high-frequency HTTP/Web path scans, credential brute-forcing, protocol anomalies, dangerous Redis commands, and distributed scans.
- **Trusted IP / Scanner Whitelist**: Filter authorized vulnerability scanners (Nessus, OpenVAS) or monitoring nodes (Zabbix, Prometheus) by IP or CIDR using either **`INFO Log Only (0 Risk Score, No Alert)`** or **`Ignore Completely`**, synced automatically to all probes.
- **Exponential Decay Risk Engine**: Models attacker risk via half-life decay $S(t) = S_0 \cdot 2^{-\Delta t / T_{1/2}}$.
- **8 Native Notification Channels & Probe Offline Watchdog**:
  1. **Bark (iOS Instant Push)** — supports official `api.day.app` or self-hosted servers, `timeSensitive` & `critical` silent-mode bypass alerts.
  2. **Telegram Bot** — supports DMs, groups, supergroup topics, custom API reverse proxies, and `http`/`socks5` proxies.
  3. **ntfy** — supports `ntfy.sh` or self-hosted servers with `tk_` token / Basic auth.
  4. **Gotify** — Markdown cards with dynamic alert-level priority mapping for self-hosted NAS setups.
  5. **SMTP Email** — one-click presets for Gmail, Outlook, QQ, 163, 126 (`465 SSL` / `587 STARTTLS`, `AUTH LOGIN` & `PLAIN`, dark HTML alert cards).
  6. **DingTalk Robot** — HMAC-SHA256 signed Markdown cards.
  7. **Feishu / Lark Robot** — signed interactive alert cards.
  8. **Generic HTTP Webhook** — signed with `X-Cobweb-Signature` (HMAC-SHA256).
  - All channel credentials are encrypted at rest with **AES-256-GCM**, protected against cloud-metadata SSRF, and backed by cooldown deduplication + exponential backoff retry queues.

---

## 2. OS & Architecture Compatibility

| Component | Target | Supported OS Versions | Boot Persistence Mechanism |
|---|---|---|---|
| `nettrap-server`<br>`nettrap-probe` | **Windows x64** (`windows-amd64`) | **Windows 10, Windows 11**<br>**Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025** | Native Windows SCM Service (`sc.exe` + `Tcpip` dependency + 5s crash recovery) |
| `nettrap-server`<br>`nettrap-probe` | **Linux x86_64** (`linux-amd64`) | Ubuntu 20.04+, Debian 11+, Rocky/AlmaLinux 8/9, CentOS 7+ | Auto-daemonizing CLI + `systemd` unit (`Restart=always` + `CAP_NET_BIND_SERVICE`) |
| `nettrap-server`<br>`nettrap-probe` | **Linux ARM64** (`linux-arm64`) | Raspberry Pi, AWS Graviton, Kunpeng / Phytium, OpenWrt/ARM64 Linux | Auto-daemonizing CLI + `systemd` unit (`Restart=always` + `CAP_NET_BIND_SERVICE`) |

---

## 3. Quick Start (Deployment & Operations)

### 3.1 Deploy Central Server (`nettrap-server`)

#### Option A: Linux Server (Prints startup logs, then automatically detaches to background)
```bash
chmod +x ./bin/nettrap-server-linux-amd64

# 1. Start server: prints real bind logs, then detaches into background (safe to close SSH; logs rotate in ./logs/cobweb-server.log)
./bin/nettrap-server-linux-amd64 -web 0.0.0.0:8090 -hub 0.0.0.0:50006

# 2. Stop / Check status / Restart background daemon
./bin/nettrap-server-linux-amd64 stop
./bin/nettrap-server-linux-amd64 status
./bin/nettrap-server-linux-amd64 restart

# 3. Optional: Register as systemd service for automatic startup across machine reboots
sudo ./bin/nettrap-server-linux-amd64 -web 0.0.0.0:8090 -hub 0.0.0.0:50006 -install-service
```

#### Option B: Windows Server / Desktop (`Win10` / `Win11` / `Server 2012 ~ 2025`)
```powershell
# 1. Run interactively in console
.\bin\nettrap-server.exe -web 0.0.0.0:8090 -hub 0.0.0.0:50006

# 2. Install as auto-start Windows Service (run PowerShell/CMD as Administrator)
.\bin\nettrap-server.exe -web 0.0.0.0:8090 -hub 0.0.0.0:50006 -install-service

# 3. Stop and uninstall Windows Service
.\bin\nettrap-server.exe -uninstall-service
```

Open `http://<SERVER_IP>:8090` in your browser. On first launch, complete the **Initial Administrator Setup** (no default credentials exist; password requires at least 8 characters with letters and numbers).

---

### 3.2 Deploy Deception Probes (`nettrap-probe`)

> **Prerequisite**: Ensure inbound **`TCP 50006`** on the Central Server is reachable from probe hosts.

#### Method 1 (Recommended): One-Click Pre-Configured Package from Web Console
1. Sign in to the Web Console -> go to **Probe Nodes (`/probes`)** -> click **`+ Package & Download Probe`**.
2. Select target OS/Arch (**Windows x64 `.zip`**, **Linux x86_64 `.tar.gz`**, or **Linux ARM64 `.tar.gz`**), verify `ServerIP:50006`, set a probe name/zone, and customize the preset honeypot ports (e.g., disable port `22` on a Linux host if OpenSSH already uses port `22`).
3. Extract on the target machine (`probe.yaml` already contains a unique `ntk_` token and server `sha256` TLS pin):
   - **Windows**:
     - Interactive test: double-click `start-probe.bat`
     - Auto-start background service: right-click `install-service.bat` -> **Run as Administrator**
   - **Linux**:
     ```bash
     tar -xzf nettrap-probe-linux-amd64.tar.gz && cd nettrap-probe
     # Start probe (prints listener & registration logs, then detaches into background)
     ./nettrap-probe
     # Stop / Status / Restart:
     ./nettrap-probe stop
     ./nettrap-probe status
     ./nettrap-probe restart
     # Optional: Install systemd service for reboot persistence:
     sudo ./install-service.sh
     ```

#### Method 2: Standalone Binary + CLI Parameters
Switch to **Option 2: Standalone Binary + CLI Launch** in the deploy wizard, issue a dedicated token, and run:

```powershell
# Windows: Save config and install as auto-start Windows Service (Administrator)
.\nettrap-probe.exe -server 192.168.1.10:50006 -token "ntk_xxx" -tls-pin "sha256:xxx" `
  -name "Finance-Probe-01" -region "VLAN20" `
  -ports "21:ftp,80:http,443:https,445:smb,1433:mssql,3389:rdp,6379:redis,8080:http,8848:nacos" `
  -install-service
```

```bash
# Linux: Pass token via environment variable (avoids exposing token in ps aux), save 0600 probe.yaml & install systemd service
chmod +x ./nettrap-probe-linux-amd64
sudo COBWEB_PROBE_TOKEN="ntk_xxx" ./nettrap-probe-linux-amd64 \
  -server 192.168.1.10:50006 -tls-pin "sha256:xxx" -name "Prod-Probe-01" -region "Prod" -install-service
```

---

### 3.3 Docker Compose Deployment

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f cobweb-server
```

---

## 4. Web Security Operations Console Guide

| Module | Route | Key Capabilities |
|---|---|---|
| **Dashboard** | `/dashboard` | Global or per-probe KPIs, hourly event/alert trends, event type pie chart, top targeted ports/services, top source IPs, and dynamic risk leaderboard. |
| **Probe Nodes** | `/probes` | Card & table views of probe health, memory/DB usage, one-click `.zip`/`.tar.gz` probe packager, token management/revocation, and remote port control. |
| **Live Monitor** | `/monitor` | Same-origin authenticated WebSocket stream of real-time probe events and alerts with pause/resume and instant filtering. |
| **Event Logs** | `/events` | Multi-criteria search across probes, source IPs, ports, services, severities, and time ranges; 8-dimension aggregation charts; formula-safe **CSV & JSON exports**. |
| **Alert Center** | `/alerts` | Centralized attack & probe-offline alert triage (`Unhandled` / `Processing` / `Resolved` / `Ignored`), investigation notes, related raw logs, and **CSV export**. |
| **IP Profiles** | `/ip-profiles` | Cross-probe lateral movement tracking, targeted port/service footprint, auth attempt counters, auto/manual behavior tags, and risk score breakdown. |
| **Attack Timeline** | `/timeline` | Chronological per-IP attack chain reconstruction with automatic folding of consecutive duplicate scans. |
| **Probe Listeners** | `/listeners` | Remote start/stop/restart/create/edit/delete of honeypot listeners across probes, TLS cert management, and **custom single-page HTML decoy upload & sandboxed preview**. |
| **Rules & Whitelist** | `/rules` | Manage 9 built-in sliding-window rules, custom JSON rules, and **Trusted IP / CIDR Scanner Whitelists** (`INFO Log Only` vs `Ignore Completely`). |
| **Notifications** | `/notifications` | Configure **Bark, Telegram, ntfy, Gotify, SMTP Email, DingTalk, Feishu, and Webhook** channels, test delivery with one click, and inspect/retry logs. |
| **Security Audit** | `/security` | 20 automated deployment security baseline checks (bind exposure, TLS/token hygiene, file permissions, SQLite health, password age) and audit history. |
| **Settings** | `/settings` | Interface language (`Browser Auto` / `English` / `简体中文`), zero-downtime **Force HTTPS**, offline probe alerts, retention policies, online `VACUUM INTO` backups/restores, session management, and admin audit logs. |

---

## 5. CLI Flags & Environment Variables Reference

### 5.1 Central Server (`nettrap-server`)
| Flag / Command | Example | Description |
|---|---|---|
| `stop` / `status` / `restart` | `./nettrap-server-linux-amd64 stop` | Stop, check status, or restart the background daemon |
| `-f` / `-foreground` | `-foreground` | Keep process in foreground (auto-enabled under Docker PID 1 & systemd) |
| `-config` | `-config ./server.yaml` | Path to server YAML config (auto-detects `./server.yaml` or `/etc/nettrap/server.yaml`) |
| `-web` | `-web 0.0.0.0:8090` | Shorthand Web console bind `IP:Port` |
| `-bind` / `-port` | `-bind 0.0.0.0 -port 8090` | Separate Web console bind IP and port |
| `-https` | `-https` | Enable Force-HTTPS redirect on Web console at startup |
| `-hub` | `-hub 0.0.0.0:50006` | Shorthand Probe Hub bind `IP:Port` |
| `-no-hub-tls` | `-no-hub-tls` | Disable TLS on port `50006` (troubleshooting only) |
| `-data-dir` | `-data-dir ./data` | Directory for SQLite DB, backups, certs, and `master.key` |
| `-binaries-dir` | `-binaries-dir ./bin` | Directory containing prebuilt probe binaries for Web packaging |
| `-save-config` | `-save-config` | Persist current CLI flags to `server.yaml` (`0600` permissions) |
| `-install-service` | `-install-service` | Install & start OS boot service (`NetTrapServer` / `nettrap-server.service`) |
| `-uninstall-service` | `-uninstall-service` | Stop & remove OS boot service |
| `-version` | `-version` | Print version, OS/Arch, and Go toolchain info |

### 5.2 Honeypot Probe (`nettrap-probe`)
| Flag / Command | Example | Description |
|---|---|---|
| `stop` / `status` / `restart` | `./nettrap-probe-linux-amd64 stop` | Stop, check status, or restart the background probe daemon |
| `-f` / `-foreground` | `-foreground` | Keep probe in foreground without detaching |
| `-config` | `-config ./probe.yaml` | Path to probe YAML config (auto-detects `./probe.yaml` beside binary) |
| `-server` | `-server 10.0.0.10:50006` | Central Server Probe Hub address (`Host:50006`) |
| `-token` | `-token "ntk_..."` | Probe auth token (or set `COBWEB_PROBE_TOKEN` env var) |
| `-tls-pin` | `-tls-pin "sha256:..."` | Server `50006` certificate SHA-256 fingerprint (enables TLS + MITM pinning) |
| `-tls` / `-tls-skip-verify` | `-tls -tls-skip-verify` | Enable TLS without fingerprint check (isolated test labs only) |
| `-id` / `-name` | `-name "NAS-Probe-01"` | Custom probe ID and display name |
| `-region` | `-region "Homelab-LAN"` | Network zone / VLAN label |
| `-ip` | `-ip 192.168.1.50` | Explicit local IP reported to server |
| `-bind` | `-bind 0.0.0.0` | Default bind IP for honeypot listeners |
| `-ports` | `-ports "21:ftp,80:http,3306:mysql,5432:postgresql,6379:redis"` | Custom listener list (`ftp/ssh/http/https/smb/mssql/mysql/postgresql/oracle/rdp/redis/nacos`) |
| `-html` | `-html ./custom-login.html` | Load a local single-page `.html` decoy (`<= 512 KB`) for HTTP/HTTPS ports |
| `-data-dir` | `-data-dir ./probe-data` | Directory for local SQLite outbox DB and TLS certificates |
| `-save-config` | `-save-config` | Persist CLI flags to `probe.yaml` (`0600` permissions) |
| `-install-service` | `-install-service` | Save config & install OS boot service (`NetTrapProbe` / `nettrap-probe.service`) |
| `-uninstall-service` | `-uninstall-service` | Stop & remove probe OS service |

---

## 6. Architecture & Developer Guide

### 6.1 Project Layout
```text
├── cmd/
│   ├── nettrap-server/      # Central Server entrypoint (Web :8090 + Probe Hub :50006)
│   ├── nettrap-probe/       # Standalone Probe entrypoint (honeypots + local SQLite + 50006 sync)
│   ├── pepatch/             # Windows PE header patcher (sets OS/Subsystem to NT 6.2 for Server 2012+)
│   └── nettrap/             # All-in-one standalone entrypoint
├── internal/
│   ├── alert/               # Alert deduplication, lifecycle triage & CSV formula-safe export
│   ├── api/                 # REST handlers, CSRF/ACL/HTTPS middleware & embedded SPA (webdist)
│   ├── auth/                # bcrypt hashing, login lockout & multi-session management
│   ├── config/              # Role-aware YAML config & environment overrides
│   ├── crypto/              # AES-256-GCM KeyBox, ECDSA certs/pinning, secret redaction & DualTLSListener
│   ├── detector/            # Sliding-window scan detection & custom rule engine
│   ├── event/               # Bounded batch writer, whitelist filter, deferred-join pagination & exports
│   ├── listener/            # Per-port goroutine manager, IP rate limits & in-memory HTML decoy cache
│   ├── model/               # Core domain models
│   ├── notify/              # 8 notification providers (Bark/TG/ntfy/Gotify/SMTP/DingTalk/Feishu/Webhook)
│   ├── probe/               # 50006 TLS Hub, resilient Probe Agent, offline watchdog & archive packager
│   ├── profile/             # Cross-probe IP profiling & automatic tagging
│   ├── protocol/            # Low-interaction simulators (FTP/SSH/HTTP/HTTPS/SMB/MSSQL/RDP/Redis/Nacos)
│   ├── risk/                # Half-life exponential decay risk scoring engine
│   ├── security/            # 20-point environment security baseline auditor
│   ├── service/             # Unix auto-daemon/PID/log-rotator, systemd installer & Windows SCM wrapper
│   ├── storage/             # SQLite WAL read/write pools, migrations (v1~v5), backups & chunked pruning
│   ├── task/                # Scheduled retention cleanup & risk decay worker
│   ├── timeline/            # Attack chain builder & consecutive event folder
│   ├── whitelist/           # Trusted IP/CIDR matcher
│   └── ws/                  # Same-origin verified WebSocket hub
├── web/                     # Vue 3 + TypeScript + Vite + Element Plus + ECharts (adaptive EN / zh-CN)
├── configs/                 # Example Server & Probe YAML templates
├── deploy/systemd/          # Hardened Linux systemd service templates
└── scripts/                 # Linux install.sh, upgrade.sh, and uninstall.sh scripts
```

### 6.2 Building from Source
Requirements: **Go 1.24+** (pure-Go SQLite via `modernc.org/sqlite`, `CGO_ENABLED=0`, no C compiler required) and **Node.js 20+**.

```bash
# 1. Build frontend SPA (outputs lazy-loaded chunks into internal/api/webdist)
cd web
npm install
npm run build
cd ..

# 2. Cross-compile all Server & Probe binaries into ./bin/
make build-all-platforms

# 3. Run the full test suite
go test -v -count=1 ./...
```

### 6.3 Extending New Protocol Simulators
1. Create a protocol handler in `internal/protocol/` using `ConnContext` (`cc.Conn`, `cc.Honeypot`, `cc.Emit`).
2. Enforce strict low-interaction safety: set read/write deadlines (`SetReadDeadline` / `SetWriteDeadline`), bound reads with `io.LimitReader`, redact credentials via `crypto.RedactText` / `crypto.RedactSecretSummary`, and emit structured `model.Event` records.
3. Register the protocol key in `SupportedProtocols` (`internal/listener/manager.go`) and `protocol.Dispatch` (`internal/protocol/protocol.go`).

### 6.4 High-Volume Million-Row SQLite Engine
1. **Dedicated Read/Write Pools + WAL + 256 MB `mmap`**: Single serialized `WriteDB` paired with concurrent `ReadDB` connections (`journal_mode=WAL`, `synchronous=NORMAL`, `cache_size=64MB`).
2. **Micro-Batched Ingestion**: `event.Service` buffers up to `16,384` events in memory and commits `400 rows / 150ms` per single prepared transaction.
3. **O(1) Materialized Counters**: `stats_counters` and `hourly_metrics` eliminate full-table `SELECT COUNT(1)` scans on multi-million-row tables.
4. **`rowid` Deferred Joins**: Deep pagination scans narrow covering indexes first, then fetches JSON columns by `rowid` in milliseconds.
5. **Bounded Chunk Deletion (`DeleteInChunks`)**: Retention pruning deletes `2,500` rows per micro-transaction, yielding write locks between chunks.

### 6.5 Windows Server 2012 Compatibility
Go 1.21+ stamps Windows PE binaries with `MajorOperatingSystemVersion = 10.0` / `MajorSubsystemVersion = 10.0`, which causes Windows Server 2012 (`NT 6.2`) / 2012 R2 (`NT 6.3`) to reject executables with *"not a valid Win32 application"*. During build, `cmd/pepatch` patches the PE OptionalHeader version fields to `6.2`, ensuring full compatibility from Windows Server 2012 through Windows 11 and Windows Server 2025.

---

## 7. Security Baseline & Troubleshooting

1. **`Permission Denied` when binding ports `< 1024` (`21/22/80/443/445`) on Linux?**
   - Privileged ports on Linux require `CAP_NET_BIND_SERVICE` or root. Run `sudo ./install-service.sh` or grant capability manually: `sudo setcap 'cap_net_bind_service=+ep' ./nettrap-probe-linux-amd64`.
2. **`Port Conflict` on port `22` or `445`?**
   - Another service on the host (e.g., Linux `sshd` on `22`, or Windows `LanmanServer` SMB on `445`) already binds that port. Disable the conflicting listener in **Probe Listeners (`/listeners`)** (or before downloading the probe bundle), or move your host SSH daemon to a non-standard port so port `22` can act as a honeypot.
3. **Browser certificate warning after enabling `Force HTTPS`?**
   - Expected when using the auto-generated self-signed ECDSA certificate (click *Advanced -> Proceed*). To use a trusted CA certificate, configure `server.tls_cert_file` and `server.tls_key_file` in `server.yaml`.
4. **Notification push blocked to a LAN NAS server (`192.168.x.x` / `10.x.x.x`)?**
   - Enable **`Allow Private LAN`** in the notification channel dialog (enabled automatically for LAN Gotify addresses) so SSRF protection permits delivery to your private self-hosted endpoint.
