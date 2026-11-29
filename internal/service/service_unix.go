//go:build !windows

package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func PrepareServiceWorkingDir() {}

func RunIfWindowsService(serviceName string, runFn func(ctx context.Context) error) (bool, error) {
	return false, nil
}

func normalizeSystemdBase(serviceName string) string {
	s := strings.TrimSpace(serviceName)
	switch strings.ToLower(s) {
	case "nettrapprobe", "nettrap-probe", "cobwebprobe", "cobweb-probe":
		return "nettrap-probe"
	case "nettrapserver", "nettrap-server", "cobwebserver", "cobweb-server":
		return "nettrap-server"
	default:
		return strings.ToLower(s)
	}
}

func InstallService(serviceName, displayName, description string, extraArgs []string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("请使用 root 或 sudo 权限安装 systemd 服务")
	}
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exePath, _ = filepath.Abs(exePath)
	workDir := filepath.Dir(exePath)

	baseName := normalizeSystemdBase(serviceName)
	targetBin := "/usr/local/bin/" + baseName
	if exePath != targetBin {
		if data, readErr := os.ReadFile(exePath); readErr == nil {
			if writeErr := os.WriteFile(targetBin, data, 0755); writeErr == nil {
				exePath = targetBin
			}
		}
	}
	if p, err := exec.LookPath("setcap"); err == nil && strings.Contains(baseName, "probe") {
		_ = exec.Command(p, "cap_net_bind_service=+ep", exePath).Run()
	}

	unitName := baseName + ".service"
	var quotedArgs []string
	quotedArgs = append(quotedArgs, exePath)
	for _, a := range extraArgs {
		if strings.ContainsAny(a, " \t") {
			quotedArgs = append(quotedArgs, fmt.Sprintf(`"%s"`, a))
		} else {
			quotedArgs = append(quotedArgs, a)
		}
	}
	execCmd := strings.Join(quotedArgs, " ")

	unitContent := fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
ExecStart=%s
Restart=always
RestartSec=5s
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`, description, workDir, execCmd)

	unitPath := filepath.Join("/etc/systemd/system", unitName)
	if err := os.WriteFile(unitPath, []byte(unitContent), 0644); err != nil {
		return err
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("daemon-reload: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("systemctl", "enable", "--now", unitName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now: %v (%s)", err, string(out))
	}
	return nil
}

func UninstallService(serviceName string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("请使用 root 或 sudo 权限卸载 systemd 服务")
	}
	baseName := normalizeSystemdBase(serviceName)
	// Clean up both hyphenated and legacy non-hyphenated unit names if present
	for _, u := range []string{baseName + ".service", strings.ToLower(serviceName) + ".service"} {
		_ = exec.Command("systemctl", "stop", u).Run()
		_ = exec.Command("systemctl", "disable", u).Run()
		_ = os.Remove(filepath.Join("/etc/systemd/system", u))
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}
