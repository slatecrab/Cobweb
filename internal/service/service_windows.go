//go:build windows

package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
)

type winSvcHandler struct {
	runFn func(ctx context.Context) error
}

func (h *winSvcHandler) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- h.runFn(ctx)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	loop:
	for {
		select {
		case err := <-doneCh:
			cancel()
			if err != nil {
				changes <- svc.Status{State: svc.Stopped}
				return true, 1
			}
			break loop
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-doneCh:
				case <-time.After(10 * time.Second):
				}
				break loop
			}
		}
	}
	changes <- svc.Status{State: svc.Stopped}
	return false, 0
}

// PrepareServiceWorkingDir switches CWD from C:\Windows\System32 to the executable's directory
// when launched by Windows SCM on boot, ensuring relative paths like ./probe-data resolve accurately.
func PrepareServiceWorkingDir() {
	if isSvc, err := svc.IsWindowsService(); err == nil && isSvc {
		if exe, exeErr := os.Executable(); exeErr == nil {
			_ = os.Chdir(filepath.Dir(exe))
		}
	}
}

// RunIfWindowsService checks if the process was launched by Windows Service Control Manager (Win2012~Win2025/Win10/11).
// If yes, it handles SCM lifecycle events and returns (true, err). Otherwise returns (false, nil).
func RunIfWindowsService(serviceName string, runFn func(ctx context.Context) error) (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, nil
	}
	if exe, exeErr := os.Executable(); exeErr == nil {
		_ = os.Chdir(filepath.Dir(exe))
	}
	return true, svc.Run(serviceName, &winSvcHandler{runFn: runFn})
}

func InstallService(serviceName, displayName, description string, extraArgs []string) error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exePath, _ = filepath.Abs(exePath)

	var quotedArgs []string
	quotedArgs = append(quotedArgs, fmt.Sprintf(`"%s"`, exePath))
	for _, a := range extraArgs {
		if strings.ContainsAny(a, " \t") {
			quotedArgs = append(quotedArgs, fmt.Sprintf(`"%s"`, a))
		} else {
			quotedArgs = append(quotedArgs, a)
		}
	}
	binPath := strings.Join(quotedArgs, " ")

	// Compatible with sc.exe on Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025 / Win10 / Win11
	_ = exec.Command("sc.exe", "stop", serviceName).Run()
	_ = exec.Command("sc.exe", "delete", serviceName).Run()
	time.Sleep(500 * time.Millisecond)

	out, err := exec.Command("sc.exe", "create", serviceName, "binPath=", binPath, "DisplayName=", displayName, "start=", "auto", "depend=", "Tcpip").CombinedOutput()
	if err != nil {
		return fmt.Errorf("sc create failed (请以管理员身份运行): %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("sc.exe", "description", serviceName, description).Run()
	_ = exec.Command("sc.exe", "failure", serviceName, "reset=", "60", "actions=", "restart/5000/restart/5000/restart/5000").Run()
	_ = exec.Command("sc.exe", "failureflag", serviceName, "1").Run()

	startOut, err := exec.Command("sc.exe", "start", serviceName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("服务已注册但启动失败: %v (%s)", err, strings.TrimSpace(string(startOut)))
	}
	return nil
}

func UninstallService(serviceName string) error {
	_ = exec.Command("sc.exe", "stop", serviceName).Run()
	time.Sleep(500 * time.Millisecond)
	out, err := exec.Command("sc.exe", "delete", serviceName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("卸载 Windows 服务失败 (请以管理员身份运行): %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
