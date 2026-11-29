package service

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	daemonChildEnvKey = "_COBWEB_DAEMON_CHILD"
	readySentinel     = "\x00COBWEB_READY\x00"
	maxLogFileSize    = 20 * 1024 * 1024 // 20 MB per log file
	maxLogBackups     = 3
)

// ExtractSubcommand checks if the first positional CLI argument is start / stop / status / restart,
// returning the action (lowercased) and stripping it from os.Args so standard flag.Parse() works cleanly.
func ExtractSubcommand() string {
	if len(os.Args) < 2 {
		return ""
	}
	first := strings.ToLower(strings.TrimSpace(os.Args[1]))
	switch first {
	case "start", "stop", "status", "restart":
		os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
		return first
	}
	return ""
}

func resolveDaemonPaths(roleName string) (pidFile string, logFile string) {
	exePath, err := os.Executable()
	exeDir := "."
	if err == nil {
		if resolved, symErr := filepath.EvalSymlinks(exePath); symErr == nil {
			exePath = resolved
		}
		if abs, absErr := filepath.Abs(exePath); absErr == nil {
			exeDir = filepath.Dir(abs)
		}
	}

	// Prefer placing .pid and logs/ right beside the binary when writable (most common standalone CLI usage)
	if isDirWritable(exeDir) && exeDir != "/usr/local/bin" && exeDir != "/usr/bin" {
		logDir := filepath.Join(exeDir, "logs")
		_ = os.MkdirAll(logDir, 0750)
		return filepath.Join(exeDir, roleName+".pid"), filepath.Join(logDir, roleName+".log")
	}

	// System path fallback
	sysLogDir := "/var/log/nettrap"
	if os.MkdirAll(sysLogDir, 0750) == nil && isDirWritable(sysLogDir) {
		runDir := "/var/run"
		if !isDirWritable(runDir) {
			runDir = sysLogDir
		}
		return filepath.Join(runDir, roleName+".pid"), filepath.Join(sysLogDir, roleName+".log")
	}

	tmpDir := os.TempDir()
	return filepath.Join(tmpDir, roleName+".pid"), filepath.Join(tmpDir, roleName+".log")
}

func candidatePIDFiles(roleName string) []string {
	primaryPID, _ := resolveDaemonPaths(roleName)
	list := []string{primaryPID}
	if cwd, err := os.Getwd(); err == nil {
		list = append(list, filepath.Join(cwd, roleName+".pid"))
	}
	list = append(list,
		filepath.Join("/var/run", roleName+".pid"),
		filepath.Join("/var/log/nettrap", roleName+".pid"),
		filepath.Join(os.TempDir(), roleName+".pid"),
	)
	seen := map[string]struct{}{}
	var unique []string
	for _, p := range list {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			unique = append(unique, p)
		}
	}
	return unique
}

func isDirWritable(dir string) bool {
	testFile := filepath.Join(dir, fmt.Sprintf(".cobweb_wtest_%d", os.Getpid()))
	f, err := os.OpenFile(testFile, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return false
	}
	_ = f.Close()
	_ = os.Remove(testFile)
	return true
}

// DaemonLogWriter writes structured logs to a size-rotated disk file AND tees startup logs
// to the parent terminal pipe until NotifyReady() detaches it.
type DaemonLogWriter struct {
	mu          sync.Mutex
	logPath     string
	file        *os.File
	curSize     int64
	startupPipe *os.File
}

func newDaemonLogWriter(logPath string, startupPipe *os.File) (*DaemonLogWriter, error) {
	if err := os.MkdirAll(filepath.Dir(logPath), 0750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	var sz int64
	if st, statErr := f.Stat(); statErr == nil {
		sz = st.Size()
	}
	return &DaemonLogWriter{
		logPath:     logPath,
		file:        f,
		curSize:     sz,
		startupPipe: startupPipe,
	}, nil
}

func (w *DaemonLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.startupPipe != nil {
		_, _ = w.startupPipe.Write(p)
	}
	if w.file == nil {
		return len(p), nil
	}
	if w.curSize+int64(len(p)) > maxLogFileSize {
		w.rotateLocked()
	}
	n, err := w.file.Write(p)
	w.curSize += int64(n)
	return n, err
}

func (w *DaemonLogWriter) rotateLocked() {
	_ = w.file.Close()
	for i := maxLogBackups - 1; i >= 1; i-- {
		oldName := fmt.Sprintf("%s.%d", w.logPath, i)
		newName := fmt.Sprintf("%s.%d", w.logPath, i+1)
		_ = os.Rename(oldName, newName)
	}
	_ = os.Rename(w.logPath, w.logPath+".1")
	f, err := os.OpenFile(w.logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err == nil {
		w.file = f
		w.curSize = 0
	}
}

func (w *DaemonLogWriter) NotifyReady() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.startupPipe != nil {
		_, _ = w.startupPipe.Write([]byte(readySentinel))
		_ = w.startupPipe.Close()
		w.startupPipe = nil
	}
}

func (w *DaemonLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.startupPipe != nil {
		_ = w.startupPipe.Close()
		w.startupPipe = nil
	}
	if w.file != nil {
		err := w.file.Close()
		w.file = nil
		return err
	}
	return nil
}

var _ io.WriteCloser = (*DaemonLogWriter)(nil)
