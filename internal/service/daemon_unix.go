//go:build !windows

package service

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ShouldStayForeground returns true if explicitly requested via -foreground, or when managed by systemd / Docker PID 1.
func ShouldStayForeground(forceForegroundFlag bool) bool {
	if forceForegroundFlag {
		return true
	}
	if os.Getpid() == 1 {
		return true // Docker / Kubernetes container entrypoint
	}
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("NOTIFY_SOCKET") != "" {
		return true // Managed by systemd
	}
	return false
}

func IsDaemonChild() bool {
	return os.Getenv(daemonChildEnvKey) == "1"
}

// IgnoreHangup prevents SIGHUP (sent when an SSH session disconnects) from ever terminating the process.
func IgnoreHangup() {
	signal.Ignore(syscall.SIGHUP)
}

// HandleDaemonCommand processes "stop" and "status" commands on Linux/Unix.
// For "restart", it stops any existing instance and returns handled=false so the caller proceeds to start a new daemon.
func HandleDaemonCommand(action, roleName, displayTitle string) (handled bool, exitCode int) {
	switch action {
	case "stop":
		pid, err := StopDaemon(roleName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[提示] %s 未在运行或停止失败: %v\n", displayTitle, err)
			return true, 1
		}
		fmt.Printf("[OK] %s 已安全停止 (PID: %d)\n", displayTitle, pid)
		return true, 0

	case "status":
		pid, pidFile := FindRunningDaemon(roleName)
		_, logPath := resolveDaemonPaths(roleName)
		if pid > 0 {
			fmt.Printf("[运行中] %s 正在后台运行 | PID: %d | PID文件: %s | 日志: %s\n", displayTitle, pid, pidFile, logPath)
			return true, 0
		}
		fmt.Printf("[未运行] %s 当前未在后台运行\n", displayTitle)
		return true, 3

	case "restart":
		if pid, err := StopDaemon(roleName); err == nil && pid > 0 {
			fmt.Printf("[OK] 已停止旧的 %s 进程 (PID: %d)，正在重新启动...\n", displayTitle, pid)
			time.Sleep(300 * time.Millisecond)
		}
		return false, 0
	}
	return false, 0
}

// SpawnBackgroundAndWaitReady spawns a detached setsid() background daemon on Linux,
// streams all real startup logs live to the terminal, and exits 0 once NotifyReady() fires (or 1 on startup error).
func SpawnBackgroundAndWaitReady(roleName, displayTitle string) {
	if existingPID, _ := FindRunningDaemon(roleName); existingPID > 0 {
		_, logPath := resolveDaemonPaths(roleName)
		fmt.Printf("[提示] %s 已在后台运行中 (PID: %d)\n", displayTitle, existingPID)
		fmt.Printf("       运行日志: %s\n", logPath)
		fmt.Printf("       停止命令: %s stop  |  重启命令: %s restart\n", os.Args[0], os.Args[0])
		os.Exit(0)
	}

	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] 无法定位可执行文件路径: %v\n", err)
		os.Exit(1)
	}
	if resolved, symErr := filepath.EvalSymlinks(exePath); symErr == nil {
		exePath = resolved
	}

	pidPath, logPath := resolveDaemonPaths(roleName)
	if err := os.MkdirAll(filepath.Dir(logPath), 0750); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] 创建日志目录失败: %v\n", err)
		os.Exit(1)
	}

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] 打开后台日志文件 (%s) 失败: %v\n", logPath, err)
		os.Exit(1)
	}
	var startOffset int64
	if st, sErr := logFile.Stat(); sErr == nil {
		startOffset = st.Size()
	}

	devNull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] 创建启动同步管道失败: %v\n", err)
		os.Exit(1)
	}

	// Strip transient -save-config flag for child if parent already saved config
	var childArgs []string
	for _, a := range os.Args[1:] {
		if a == "-save-config" || a == "--save-config" {
			continue
		}
		childArgs = append(childArgs, a)
	}

	cmd := exec.Command(exePath, childArgs...)
	cmd.Env = append(os.Environ(), daemonChildEnvKey+"=1")
	cmd.Stdin = devNull
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.ExtraFiles = []*os.File{wPipe} // Passed as file descriptor 3 inside child
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true, // Detach from SSH controlling terminal & create independent session
	}

	if err := cmd.Start(); err != nil {
		_ = rPipe.Close()
		_ = wPipe.Close()
		_ = logFile.Close()
		fmt.Fprintf(os.Stderr, "[ERROR] 启动后台进程失败: %v\n", err)
		os.Exit(1)
	}
	childPID := cmd.Process.Pid
	_ = wPipe.Close()
	_ = logFile.Close()
	if devNull != nil {
		_ = devNull.Close()
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	// Stream child's startup logs from rPipe until child calls NotifyReady() (which sends readySentinel & closes fd 3)
	// or until child crashes/exits or 12-second startup timeout elapses.
	type pipeResult struct {
		ready bool
		text  string
	}
	pipeCh := make(chan pipeResult, 1)
	go func() {
		var allBuf bytes.Buffer
		tmp := make([]byte, 1024)
		for {
			n, rErr := rPipe.Read(tmp)
			if n > 0 {
				chunk := tmp[:n]
				allBuf.Write(chunk)
				cleaned := bytes.ReplaceAll(chunk, []byte(readySentinel), nil)
				if len(cleaned) > 0 {
					_, _ = os.Stdout.Write(cleaned)
				}
				if bytes.Contains(allBuf.Bytes(), []byte(readySentinel)) {
					pipeCh <- pipeResult{ready: true, text: allBuf.String()}
					return
				}
			}
			if rErr != nil {
				ready := bytes.Contains(allBuf.Bytes(), []byte(readySentinel))
				pipeCh <- pipeResult{ready: ready, text: allBuf.String()}
				return
			}
		}
	}()

	select {
	case res := <-pipeCh:
		_ = rPipe.Close()
		if res.ready {
			fmt.Printf("[OK] %s 已转入后台稳定守护运行 (PID: %d，断开 SSH 会话不会退出)\n", displayTitle, childPID)
			fmt.Printf("     运行日志: %s\n", logPath)
			fmt.Printf("     查看状态: %s status\n", os.Args[0])
			fmt.Printf("     停止运行: %s stop\n", os.Args[0])
			os.Exit(0)
		}
		// Pipe closed without ready sentinel -> child failed during startup!
		_ = <-waitCh
		printFallbackStartupErrors(logPath, startOffset, res.text)
		fmt.Fprintf(os.Stderr, "[ERROR] %s 启动失败，请检查上方错误提示或日志: %s\n", displayTitle, logPath)
		os.Exit(1)

	case waitErr := <-waitCh:
		_ = rPipe.Close()
		printFallbackStartupErrors(logPath, startOffset, "")
		fmt.Fprintf(os.Stderr, "[ERROR] %s 启动异常退出 (%v)，日志: %s\n", displayTitle, waitErr, logPath)
		os.Exit(1)

	case <-time.After(15 * time.Second):
		_ = rPipe.Close()
		if isPIDAlive(childPID) {
			_ = os.WriteFile(pidPath, []byte(strconv.Itoa(childPID)+"\n"), 0644)
			fmt.Printf("[OK] %s 已在后台运行 (PID: %d)\n     日志文件: %s\n     停止命令: %s stop\n",
				displayTitle, childPID, logPath, os.Args[0])
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "[ERROR] %s 启动超时，请查看日志: %s\n", displayTitle, logPath)
		os.Exit(1)
	}
}

func printFallbackStartupErrors(logPath string, offset int64, alreadyPrinted string) {
	if strings.TrimSpace(alreadyPrinted) != "" {
		return
	}
	f, err := os.Open(logPath)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Seek(offset, io.SeekStart)
	tail, _ := io.ReadAll(io.LimitReader(f, 8192))
	if len(tail) > 0 {
		_, _ = os.Stderr.Write(tail)
	}
}

// InitDaemonChildRuntime sets up SIGHUP immunity, writes the PID file, and returns the rotating log writer + ready callback.
func InitDaemonChildRuntime(roleName string) (logOut io.Writer, notifyReady func(), cleanup func()) {
	IgnoreHangup()
	if !IsDaemonChild() {
		return os.Stdout, func() {}, func() {}
	}

	pidPath, logPath := resolveDaemonPaths(roleName)
	_ = os.MkdirAll(filepath.Dir(pidPath), 0750)
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0644)

	startupPipe := os.NewFile(3, "cobweb-startup-pipe")
	dw, err := newDaemonLogWriter(logPath, startupPipe)
	if err != nil {
		if startupPipe != nil {
			_, _ = startupPipe.Write([]byte(readySentinel))
			_ = startupPipe.Close()
		}
		return os.Stdout, func() {}, func() { _ = os.Remove(pidPath) }
	}

	return dw, dw.NotifyReady, func() {
		_ = dw.Close()
		_ = os.Remove(pidPath)
	}
}

func FindRunningDaemon(roleName string) (int, string) {
	for _, pf := range candidatePIDFiles(roleName) {
		raw, err := os.ReadFile(pf)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || pid <= 1 || pid == os.Getpid() {
			continue
		}
		if isPIDAlive(pid) && pidMatchesRole(pid, roleName) {
			return pid, pf
		}
	}

	// Fallback: scan /proc/*/exe matching current executable path in case PID file was deleted
	myExe, err := os.Executable()
	if err == nil {
		if resolved, sErr := filepath.EvalSymlinks(myExe); sErr == nil {
			myExe = resolved
		}
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pid, pErr := strconv.Atoi(e.Name())
			if pErr != nil || pid <= 1 || pid == os.Getpid() {
				continue
			}
			if target, lErr := os.Readlink(filepath.Join("/proc", e.Name(), "exe")); lErr == nil {
				// Strip " (deleted)" suffix if binary was overwritten during upgrade
				cleanTarget := strings.TrimSuffix(target, " (deleted)")
				if cleanTarget == myExe {
					return pid, "/proc/" + e.Name()
				}
			}
		}
	}
	return 0, ""
}

func StopDaemon(roleName string) (int, error) {
	pid, pidFile := FindRunningDaemon(roleName)
	if pid <= 0 {
		return 0, errors.New("未找到正在运行的后台进程")
	}

	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return pid, fmt.Errorf("发送停止信号失败 (请确认权限，如使用 sudo): %w", err)
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if !isPIDAlive(pid) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if isPIDAlive(pid) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		time.Sleep(150 * time.Millisecond)
	}

	if pidFile != "" && !strings.HasPrefix(pidFile, "/proc/") {
		_ = os.Remove(pidFile)
	}
	for _, pf := range candidatePIDFiles(roleName) {
		_ = os.Remove(pf)
	}
	return pid, nil
}

func isPIDAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func pidMatchesRole(pid int, roleName string) bool {
	cmdBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		// Non-Linux BSD/macOS fallback without /proc: trust live PID
		return true
	}
	cmdStr := strings.ToLower(strings.ReplaceAll(string(cmdBytes), "\x00", " "))
	if strings.Contains(roleName, "server") {
		return strings.Contains(cmdStr, "server") || strings.Contains(cmdStr, "cobweb") || strings.Contains(cmdStr, "nettrap")
	}
	return strings.Contains(cmdStr, "probe") || strings.Contains(cmdStr, "cobweb") || strings.Contains(cmdStr, "nettrap")
}
