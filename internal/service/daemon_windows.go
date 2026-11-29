//go:build windows

package service

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

// On Windows, foreground console runs interactively when double-clicked, while background daemon runs via Windows SCM (-install-service).
func ShouldStayForeground(_ bool) bool {
	return true
}

func IsDaemonChild() bool {
	return false
}

func IgnoreHangup() {
	signal.Ignore(syscall.SIGHUP)
}

func HandleDaemonCommand(action, roleName, displayTitle string) (handled bool, exitCode int) {
	svcName := "NetTrapProbe"
	if roleName == "cobweb-server" {
		svcName = "NetTrapServer"
	}
	switch action {
	case "stop":
		out, err := exec.Command("sc.exe", "stop", svcName).CombinedOutput()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[提示] 停止 Windows 服务 %s 失败: %v (%s)\n", svcName, err, string(out))
			return true, 1
		}
		fmt.Printf("[OK] %s (%s) 服务已发送停止指令\n", displayTitle, svcName)
		return true, 0
	case "status":
		out, _ := exec.Command("sc.exe", "query", svcName).CombinedOutput()
		fmt.Println(string(out))
		return true, 0
	case "restart":
		_ = exec.Command("sc.exe", "stop", svcName).Run()
		out, err := exec.Command("sc.exe", "start", svcName).CombinedOutput()
		if err == nil {
			fmt.Printf("[OK] %s (%s) 服务已重启\n", displayTitle, svcName)
			return true, 0
		}
		_ = out
		return false, 0
	}
	return false, 0
}

func SpawnBackgroundAndWaitReady(_, _ string) {}

func InitDaemonChildRuntime(_ string) (logOut io.Writer, notifyReady func(), cleanup func()) {
	IgnoreHangup()
	return os.Stdout, func() {}, func() {}
}
