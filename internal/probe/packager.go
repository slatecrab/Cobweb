package probe

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"nettrap/internal/config"
	"nettrap/internal/crypto"
	"nettrap/internal/storage"
)

type ProbeTokenInfo struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Region      string     `json:"region"`
	OSArch      string     `json:"os_arch"`
	TokenPrefix string     `json:"token_prefix"`
	Enabled     bool       `json:"enabled"`
	UsedCount   int64      `json:"used_count"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type BinaryTarget struct {
	Target      string `json:"target"` // linux-amd64, linux-arm64, windows-amd64
	Label       string `json:"label"`
	FileName    string `json:"file_name"`
	Available   bool   `json:"available"`
	SizeBytes   int64  `json:"size_bytes"`
	ArchiveType string `json:"archive_type"`
}

type PackageSpec struct {
	Target     string                  `json:"target"` // linux-amd64, linux-arm64, windows-amd64
	ServerAddr string                  `json:"server_addr"`
	ProbeID    string                  `json:"probe_id"`
	ProbeName  string                  `json:"probe_name"`
	Region     string                  `json:"region"`
	BindIP     string                  `json:"bind_ip"`
	Listeners  []config.ListenerPreset `json:"listeners"`
}

var supportedTargets = []struct {
	target      string
	label       string
	candidates  []string
	outBinName  string
	archiveType string
}{
	{
		target:      "windows-amd64",
		label:       "Windows x64 (支持 Win10 / Win11 / Windows Server 2012 ~ 2025)",
		candidates:  []string{"nettrap-probe-windows-amd64.exe", "nettrap-probe.exe"},
		outBinName:  "nettrap-probe.exe",
		archiveType: "zip",
	},
	{
		target:      "linux-amd64",
		label:       "Linux x86_64 (支持 Ubuntu / Debian / Rocky / Alma / CentOS)",
		candidates:  []string{"nettrap-probe-linux-amd64"},
		outBinName:  "nettrap-probe",
		archiveType: "tar.gz",
	},
	{
		target:      "linux-arm64",
		label:       "Linux ARM64 (支持鲲鹏 / 飞腾 / 树莓派 / ARM 云主机)",
		candidates:  []string{"nettrap-probe-linux-arm64"},
		outBinName:  "nettrap-probe",
		archiveType: "tar.gz",
	},
}

func (h *Hub) ValidateProbeToken(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return strings.TrimSpace(h.cfg.ProbeHub.SharedToken) == ""
	}
	expected := strings.TrimSpace(h.cfg.ProbeHub.SharedToken)
	if expected != "" && subtle.ConstantTimeCompare([]byte(raw), []byte(expected)) == 1 {
		return true
	}

	hash := crypto.SHA256Hex(raw)
	var id int64
	err := h.store.ReadDB.QueryRow(`SELECT id FROM probe_tokens WHERE token_hash = ? AND enabled = 1`, hash).Scan(&id)
	if err != nil || id <= 0 {
		return false
	}
	now := time.Now().UTC()
	h.store.WriteMu.Lock()
	_, _ = h.store.WriteDB.Exec(`UPDATE probe_tokens SET used_count = used_count + 1, last_used_at = ? WHERE id = ?`, now, id)
	h.store.WriteMu.Unlock()
	return true
}

func (h *Hub) IssueProbeToken(name, region, osArch string) (string, *ProbeTokenInfo, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "探针接入凭证-" + time.Now().Format("0102-1504")
	}
	randHex, err := crypto.RandomHex(24)
	if err != nil {
		return "", nil, err
	}
	rawToken := "ntk_" + randHex
	prefix := rawToken[:12] + "****"
	hash := crypto.SHA256Hex(rawToken)
	now := time.Now().UTC()

	h.store.WriteMu.Lock()
	res, err := h.store.WriteDB.Exec(`
INSERT INTO probe_tokens(name, region, os_arch, token_prefix, token_hash, enabled, used_count, created_at)
VALUES (?, ?, ?, ?, ?, 1, 0, ?)`, name, strings.TrimSpace(region), osArch, prefix, hash, now)
	h.store.WriteMu.Unlock()
	if err != nil {
		return "", nil, err
	}
	id, _ := res.LastInsertId()
	return rawToken, &ProbeTokenInfo{
		ID:          id,
		Name:        name,
		Region:      region,
		OSArch:      osArch,
		TokenPrefix: prefix,
		Enabled:     true,
		CreatedAt:   now,
	}, nil
}

func (h *Hub) ListProbeTokens() ([]ProbeTokenInfo, error) {
	rows, err := h.store.ReadDB.Query(`
SELECT id, name, region, os_arch, token_prefix, enabled, used_count, last_used_at, created_at
FROM probe_tokens ORDER BY id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProbeTokenInfo, 0)
	for rows.Next() {
		var t ProbeTokenInfo
		var en int
		var lu sql.NullTime
		if rows.Scan(&t.ID, &t.Name, &t.Region, &t.OSArch, &t.TokenPrefix, &en, &t.UsedCount, &lu, &t.CreatedAt) == nil {
			t.Enabled = en == 1
			if lu.Valid {
				tm := lu.Time
				t.LastUsedAt = &tm
			}
			out = append(out, t)
		}
	}
	return out, nil
}

func (h *Hub) RevokeProbeToken(id int64) error {
	h.store.WriteMu.Lock()
	_, err := h.store.WriteDB.Exec(`DELETE FROM probe_tokens WHERE id = ?`, id)
	h.store.WriteMu.Unlock()
	return err
}

func (h *Hub) searchDirs() []string {
	var dirs []string
	if h.cfg.ProbeHub.BinariesDir != "" {
		dirs = append(dirs, h.cfg.ProbeHub.BinariesDir)
	}
	dirs = append(dirs, "./bin", "../bin", "/usr/local/share/nettrap/probes", "/usr/local/bin")
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		dirs = append(dirs, exeDir, filepath.Join(exeDir, "probes"), filepath.Join(exeDir, "..", "bin"))
	}
	return dirs
}

func (h *Hub) LocateProbeBinary(target string) (fullPath string, outBinName string, archiveType string, size int64, err error) {
	for _, st := range supportedTargets {
		if st.target != target {
			continue
		}
		for _, dir := range h.searchDirs() {
			for _, cand := range st.candidates {
				p := filepath.Join(dir, cand)
				if info, statErr := os.Stat(p); statErr == nil && !info.IsDir() && info.Size() > 0 {
					return p, st.outBinName, st.archiveType, info.Size(), nil
				}
			}
		}
		return "", st.outBinName, st.archiveType, 0, fmt.Errorf("服务端未找到 %s 预编译探针文件 (%s)，请先执行构建", target, st.candidates[0])
	}
	return "", "", "", 0, fmt.Errorf("不支持的目标平台架构: %s", target)
}

func (h *Hub) ListAvailableBinaries() []BinaryTarget {
	out := make([]BinaryTarget, 0, len(supportedTargets))
	for _, st := range supportedTargets {
		_, _, archType, sz, err := h.LocateProbeBinary(st.target)
		out = append(out, BinaryTarget{
			Target:      st.target,
			Label:       st.label,
			FileName:    st.candidates[0],
			Available:   err == nil,
			SizeBytes:   sz,
			ArchiveType: archType,
		})
	}
	return out
}

func DefaultPresetListeners(bindIP string) []config.ListenerPreset {
	if bindIP == "" {
		bindIP = "0.0.0.0"
	}
	tmpls := storage.DefaultListenerTemplates()
	out := make([]config.ListenerPreset, 0, len(tmpls))
	for _, t := range tmpls {
		out = append(out, config.ListenerPreset{
			Name:        t.Name,
			BindIP:      bindIP,
			Port:        t.Port,
			Protocol:    t.Proto,
			ServiceName: t.Service,
			Banner:      t.Banner,
			Enabled:     true,
		})
	}
	return out
}

// BuildProbeArchive generates a ready-to-deploy .zip (Windows Win10/11/2012~2025) or .tar.gz (Linux)
// containing the probe binary, pre-configured probe.yaml with an exclusive issued token, and startup/service scripts.
func (h *Hub) BuildProbeArchive(w io.Writer, spec PackageSpec) (fileName string, contentType string, rawToken string, err error) {
	if strings.TrimSpace(spec.ServerAddr) == "" {
		return "", "", "", errors.New("请填写探针回连的 Server 地址 (IP:50006)")
	}
	binPath, outBinName, archiveType, _, err := h.LocateProbeBinary(spec.Target)
	if err != nil {
		return "", "", "", err
	}

	if spec.BindIP == "" {
		spec.BindIP = "0.0.0.0"
	}
	if spec.Region == "" {
		spec.Region = "内网防区"
	}
	tokenLabel := spec.ProbeName
	if tokenLabel == "" {
		tokenLabel = "打包下载-" + spec.Target
	}
	rawToken, _, err = h.IssueProbeToken(tokenLabel, spec.Region, spec.Target)
	if err != nil {
		return "", "", "", err
	}

	listeners := spec.Listeners
	if len(listeners) == 0 {
		listeners = DefaultPresetListeners(spec.BindIP)
	} else {
		for i := range listeners {
			if listeners[i].BindIP == "" {
				listeners[i].BindIP = spec.BindIP
			}
		}
	}

	isWin := strings.HasPrefix(spec.Target, "windows-")
	dataDir := "./probe-data"

	// Export only probe-relevant YAML sections so probe.yaml is clean and never writes server/probe_hub zero blocks
	type probeYAMLDoc struct {
		Role      string                   `yaml:"role"`
		Probe     config.ProbeClientConfig `yaml:"probe"`
		Database  config.DatabaseConfig    `yaml:"database"`
		Logging   config.LoggingConfig     `yaml:"logging"`
		Honeypot  config.HoneypotConfig    `yaml:"honeypot"`
		Retention config.RetentionCfg      `yaml:"retention"`
		Risk      config.RiskConfig        `yaml:"risk"`
	}

	tlsEnabled := h.cfg.ProbeHub.TLSEnabled && h.TLSFingerprint() != ""
	tlsPin := ""
	if tlsEnabled {
		tlsPin = h.TLSFingerprint()
	}

	probeCfg := &probeYAMLDoc{
		Role: "probe",
		Probe: config.ProbeClientConfig{
			ProbeID:          strings.TrimSpace(spec.ProbeID),
			ProbeIDFile:      dataDir + "/probe.id",
			ProbeName:        strings.TrimSpace(spec.ProbeName),
			Region:           strings.TrimSpace(spec.Region),
			ServerAddr:       strings.TrimSpace(spec.ServerAddr),
			TLSEnabled:       tlsEnabled,
			TLSFingerprint:   tlsPin,
			SharedToken:      rawToken,
			HeartbeatSeconds: 10,
			SyncBatchSize:    200,
			SyncIntervalMs:   1000,
		},
		Database: config.DatabaseConfig{
			Path:          dataDir + "/probe.db",
			BackupDir:     dataDir + "/backups",
			BusyTimeoutMs: 15000,
			MaxDBSizeMB:   1024,
			MaxEventsRows: 250000,
			CleanupBatch:  2500,
		},
		Logging: config.LoggingConfig{
			Level:  "info",
			Format: "text",
		},
		Honeypot: config.HoneypotConfig{
			DefaultBindIP:             spec.BindIP,
			MaxConnectionsPerListener: 256,
			MaxConnectionsPerIP:       16,
			ReadTimeoutSeconds:        10,
			WriteTimeoutSeconds:       10,
			MaxSessionSeconds:         30,
			MaxHTTPBodyBytes:          65536,
			MaxSummaryBytes:           2048,
			CertDir:                   dataDir + "/certs",
			SeedDefaultListeners:      true,
			Listeners:                 listeners,
		},
		Retention: config.RetentionCfg{
			EventDays:            15,
			AlertDays:            30,
			AuditDays:            30,
			AutoCleanupEnabled:   true,
			CleanupIntervalHours: 4,
		},
		Risk: config.RiskConfig{
			HalfLifeHours: 24,
			MaxScore:      100,
			LowMax:        19.99,
			MediumMax:     39.99,
			HighMax:       69.99,
		},
	}

	yamlBytes, err := yaml.Marshal(probeCfg)
	if err != nil {
		return "", "", "", err
	}

	if isWin || archiveType == "zip" {
		fileName = fmt.Sprintf("nettrap-probe-%s.zip", spec.Target)
		contentType = "application/zip"
		err = writeWindowsZip(w, binPath, outBinName, yamlBytes, spec.ServerAddr)
		return fileName, contentType, rawToken, err
	}

	fileName = fmt.Sprintf("nettrap-probe-%s.tar.gz", spec.Target)
	contentType = "application/gzip"
	err = writeLinuxTarGz(w, binPath, outBinName, yamlBytes, spec.ServerAddr)
	return fileName, contentType, rawToken, err
}

func writeWindowsZip(w io.Writer, binPath, outBinName string, yamlBytes []byte, serverAddr string) error {
	zw := zip.NewWriter(w)
	defer zw.Close()

	// 1. Binary
	inBin, err := os.Open(binPath)
	if err != nil {
		return err
	}
	defer inBin.Close()
	st, err := inBin.Stat()
	if err != nil {
		return err
	}
	hdr, err := zip.FileInfoHeader(st)
	if err != nil {
		return err
	}
	hdr.Name = "nettrap-probe/" + outBinName
	hdr.Method = zip.Deflate
	bw, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	if _, err := io.Copy(bw, inBin); err != nil {
		return err
	}

	addText := func(name, content string) error {
		crlf := strings.ReplaceAll(strings.ReplaceAll(content, "\r\n", "\n"), "\n", "\r\n")
		fw, err := zw.Create("nettrap-probe/" + name)
		if err != nil {
			return err
		}
		_, err = fw.Write([]byte(crlf))
		return err
	}

	if err := addText("probe.yaml", string(yamlBytes)); err != nil {
		return err
	}

	startBat := `@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo [Cobweb 蛛网探针] 正在以前台控制台模式启动 (支持 Win10 / Win11 / Windows Server 2012~2025)...
"%~dp0nettrap-probe.exe" -config "%~dp0probe.yaml"
pause
`
	installBat := `@echo off
chcp 65001 >nul
cd /d "%~dp0"
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] 请右键点击本脚本，选择【以管理员身份运行】以注册 Windows 系统服务！
    pause
    exit /b 1
)
"%~dp0nettrap-probe.exe" -config "%~dp0probe.yaml" -install-service
echo [OK] Cobweb 蛛网探针 (NetTrapProbe) Windows 系统服务已安装并设为开机自启动！
pause
`
	uninstallBat := `@echo off
chcp 65001 >nul
cd /d "%~dp0"
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] 请右键选择【以管理员身份运行】！
    pause
    exit /b 1
)
"%~dp0nettrap-probe.exe" -uninstall-service
echo [OK] Cobweb 蛛网探针 Windows 服务已停止并卸载 (本地 probe-data 数据已保留)。
pause
`
	readme := fmt.Sprintf(`Cobweb 蛛网蜜罐探针 (Windows 64位版 - 支持 Win10 / Win11 / Windows Server 2012 ~ 2025)
========================================================================================

本压缩包已内置服务端自动签发的独立鉴权凭证 (ntk_...)、服务端 50006 TLS 证书指纹及诱捕端口配置 (probe.yaml)。
默认加密回连服务端地址: %s

一、快速运行方式
  1) 临时前台运行: 双击 start-probe.bat
  2) 安装开机自启服务 (机器重启自动恢复): 右键【以管理员身份运行】 install-service.bat
  3) 卸载系统服务: 右键【以管理员身份运行】 uninstall-service.bat

二、命令行参数自定义启动示例 (可覆盖 probe.yaml)
  .\nettrap-probe.exe -config .\probe.yaml -server %s -name "办公区探针" -region "VLAN10"
  .\nettrap-probe.exe -config .\probe.yaml -ports "21:ftp,22:ssh,80:http,6379:redis,8080:http,8848:nacos"
`, serverAddr, serverAddr)

	if err := addText("start-probe.bat", startBat); err != nil {
		return err
	}
	if err := addText("install-service.bat", installBat); err != nil {
		return err
	}
	if err := addText("uninstall-service.bat", uninstallBat); err != nil {
		return err
	}
	return addText("README.txt", readme)
}

func writeLinuxTarGz(w io.Writer, binPath, outBinName string, yamlBytes []byte, serverAddr string) error {
	gz := gzip.NewWriter(w)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	now := time.Now()
	inBin, err := os.Open(binPath)
	if err != nil {
		return err
	}
	defer inBin.Close()
	st, err := inBin.Stat()
	if err != nil {
		return err
	}

	if err := tw.WriteHeader(&tar.Header{
		Name:    "nettrap-probe/" + outBinName,
		Mode:    0755,
		Size:    st.Size(),
		ModTime: now,
	}); err != nil {
		return err
	}
	if _, err := io.Copy(tw, inBin); err != nil {
		return err
	}

	addTarFile := func(name string, mode int64, content []byte) error {
		if err := tw.WriteHeader(&tar.Header{
			Name:    "nettrap-probe/" + name,
			Mode:    mode,
			Size:    int64(len(content)),
			ModTime: now,
		}); err != nil {
			return err
		}
		_, err := tw.Write(content)
		return err
	}

	if err := addTarFile("probe.yaml", 0600, yamlBytes); err != nil {
		return err
	}

	startSh := `#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
chmod 0600 ./probe.yaml 2>/dev/null || true
exec ./nettrap-probe -config ./probe.yaml "$@"
`
	stopSh := `#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
exec ./nettrap-probe stop
`
	installSh := `#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] 请使用 sudo ./install-service.sh 安装 systemd 自启服务" >&2
  exit 1
fi
mkdir -p /etc/nettrap /var/lib/nettrap-probe
install -m 0600 ./probe.yaml /etc/nettrap/probe.yaml
sed -i 's|\./probe-data|/var/lib/nettrap-probe|g' /etc/nettrap/probe.yaml
./nettrap-probe -config /etc/nettrap/probe.yaml -install-service
echo "[OK] nettrap-probe 服务已安装并启动！执行 systemctl status nettrap-probe 查看状态。"
`
	uninstallSh := `#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sudo ./nettrap-probe -uninstall-service
echo "[OK] nettrap-probe systemd 服务已卸载。"
`
	readme := fmt.Sprintf(`Cobweb 蛛网蜜罐探针 (Linux 版)
===============================
已内置专属安全凭证、服务端 50006 TLS 证书指纹与端口配置 (probe.yaml, 权限 0600)，加密回连服务端: %s

1. 命令行直接启动 (打印启动日志后自动转入后台守护，断开 SSH 不会掉线):
   tar -xzf nettrap-probe-*.tar.gz && cd nettrap-probe
   ./nettrap-probe
   (也可执行 ./start-probe.sh)

2. 停止 / 查看状态 / 重启后台探针:
   ./nettrap-probe stop
   ./nettrap-probe status
   ./nettrap-probe restart

3. 注册为 systemd 开机自启服务 (机器重启自动恢复):
   sudo ./install-service.sh
`, serverAddr)

	if err := addTarFile("start-probe.sh", 0755, []byte(startSh)); err != nil {
		return err
	}
	if err := addTarFile("stop-probe.sh", 0755, []byte(stopSh)); err != nil {
		return err
	}
	if err := addTarFile("install-service.sh", 0755, []byte(installSh)); err != nil {
		return err
	}
	if err := addTarFile("uninstall-service.sh", 0755, []byte(uninstallSh)); err != nil {
		return err
	}
	return addTarFile("README.txt", 0644, []byte(readme))
}
