package singbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Status struct {
	Running        bool      `json:"running"`
	MainPID        int       `json:"main_pid"`
	ConfigPath     string    `json:"config_path"`
	ConfigHash     string    `json:"config_hash"`
	LastAppliedAt  time.Time `json:"last_applied_at,omitempty"`
	LastAttemptAt  time.Time `json:"last_attempt_at,omitempty"`
	LastApplyOK    bool      `json:"last_apply_ok"`
	LastError      string    `json:"last_error,omitempty"`
	ReloadCount    int       `json:"reload_count"`
	ApplyCount     int       `json:"apply_count"`
	DirectCIDRs    []string  `json:"direct_cidrs"`
	PrivateDomains []string  `json:"private_domains"`
}

type Manager struct {
	mu sync.Mutex

	singBoxBin   string
	singBoxDir   string
	configPath   string
	systemctlBin string
	proxyPort    int
	uid          int
	gid          int
	pidFn        func() int
	readyFn      func() bool
	reloadFn     func(int) error
	checkFn      func(context.Context, string) error
	lastHash     string
	lastOK       bool
	status       Status
}

func NewManager(singBoxBin, singBoxDir, configPath, systemctlBin string, proxyPort int) *Manager {
	m := &Manager{
		singBoxBin:   singBoxBin,
		singBoxDir:   singBoxDir,
		configPath:   configPath,
		systemctlBin: systemctlBin,
		proxyPort:    proxyPort,
		uid:          -1,
		gid:          -1,
	}
	m.uid, m.gid = lookupSingBoxIDs()
	m.pidFn = m.defaultPID
	m.readyFn = func() bool { return TCPListenerPresent(m.proxyPort) }
	m.reloadFn = func(pid int) error {
		return syscall.Kill(pid, syscall.SIGHUP)
	}
	m.checkFn = m.defaultCheck
	m.status = Status{
		ConfigPath:     configPath,
		DirectCIDRs:    []string{},
		PrivateDomains: []string{},
	}
	return m
}

// SetHooks overrides check/pid/reload functions (used by unit tests).
func (m *Manager) SetHooks(check func(context.Context, string) error, pid func() int, reload func(int) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if check != nil {
		m.checkFn = check
	}
	if pid != nil {
		m.pidFn = pid
	}
	if reload != nil {
		m.reloadFn = reload
	}
}

// SetReadyFn overrides listener readiness check (used by unit tests).
func (m *Manager) SetReadyFn(fn func() bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn != nil {
		m.readyFn = fn
	}
}

// TCPListenerPresent reports whether a TCP socket in this network namespace is in LISTEN
// state on the given port (reads /proc/net/tcp{,6}, no external tools needed).
func TCPListenerPresent(port int) bool {
	want := fmt.Sprintf("%04X", port)
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for i := 1; i < len(lines); i++ {
			fields := strings.Fields(lines[i])
			if len(fields) < 4 {
				continue
			}
			if fields[3] != "0A" { // TCP_LISTEN
				continue
			}
			parts := strings.Split(fields[1], ":")
			if len(parts) == 2 && strings.EqualFold(parts[1], want) {
				return true
			}
		}
	}
	return false
}

func lookupSingBoxIDs() (int, int) {
	u, err := user.Lookup("sing-box")
	if err != nil || os.Geteuid() != 0 {
		return -1, -1
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return -1, -1
	}
	return uid, gid
}

func (m *Manager) defaultCheck(ctx context.Context, file string) error {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, m.singBoxBin, "check", "-c", file)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 1500 {
			msg = msg[len(msg)-1500:]
		}
		return fmt.Errorf("sing-box check failed: %w: %s", err, msg)
	}
	// sing-box check may emit deprecation warnings on stdout even on rc=0; surface them in logs.
	if msg := strings.TrimSpace(string(out)); msg != "" {
		log.Printf("sing-box check note: %s", msg)
	}
	return nil
}

func (m *Manager) defaultPID() int {
	if m.systemctlBin != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out, err := exec.CommandContext(ctx, m.systemctlBin, "show", "-p", "MainPID", "--value", "sing-box.service").Output()
		cancel()
		if err == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(out))); perr == nil && pid > 1 {
				return pid
			}
		}
	}
	// Fallback: scan /proc for running sing-box process.
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	self := os.Getpid()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(b) == 0 {
			continue
		}
		parts := strings.Split(string(b), "\x00")
		if len(parts) > 0 && strings.Contains(filepath.Base(parts[0]), "sing-box") {
			return pid
		}
	}
	return 0
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.status
	pid := m.pidFn()
	st.MainPID = pid
	st.Running = pid > 0
	st.ConfigHash = m.lastHash
	if b, err := os.ReadFile(m.configPath); err == nil {
		h := sha256.Sum256(b)
		st.ConfigHash = hex.EncodeToString(h[:])
	}
	return st
}

// Apply renders desired config, skips no-op changes, validates via `sing-box check` on a temp
// file in the same directory, atomically renames to config.json and sends SIGHUP to sing-box.
// Any failure before rename leaves the running config untouched. SIGHUP is only sent once
// sing-box's proxy listener is bound (avoiding default SIGHUP disposition during Go startup).
func (m *Manager) Apply(ctx context.Context, in RenderInput) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	b, directCIDRs, domains, err := Render(in)
	if err != nil {
		m.status.LastAttemptAt = time.Now().UTC()
		m.status.LastApplyOK = false
		m.status.LastError = err.Error()
		return Result{}, err
	}

	sum := sha256.Sum256(b)
	hash := hex.EncodeToString(sum[:])
	m.status.LastAttemptAt = time.Now().UTC()

	if hash == m.lastHash && m.lastOK {
		if existing, serr := os.ReadFile(m.configPath); serr == nil && bytes.Equal(existing, b) {
			m.status.LastApplyOK = true
			m.status.LastError = ""
			m.status.DirectCIDRs = directCIDRs
			m.status.PrivateDomains = domains
			return Result{Changed: false, Applied: true, Reloaded: false, Hash: hash}, nil
		}
	}

	if err := os.MkdirAll(filepath.Dir(m.configPath), 0o750); err != nil {
		m.status.LastApplyOK = false
		m.status.LastError = err.Error()
		return Result{}, err
	}

	tmp, err := os.CreateTemp(filepath.Dir(m.configPath), ".netbox-config-*.json")
	if err != nil {
		m.status.LastApplyOK = false
		m.status.LastError = err.Error()
		return Result{}, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op after successful rename

	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		m.status.LastApplyOK = false
		m.status.LastError = err.Error()
		return Result{}, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		m.status.LastApplyOK = false
		m.status.LastError = err.Error()
		return Result{}, err
	}
	if m.uid >= 0 && m.gid >= 0 {
		if err := tmp.Chown(m.uid, m.gid); err != nil {
			log.Printf("singbox: chown temp config failed (continuing as root owner): %v", err)
		}
	}
	if err := tmp.Close(); err != nil {
		m.status.LastApplyOK = false
		m.status.LastError = err.Error()
		return Result{}, err
	}

	// Validate before touching live config.json.
	if err := m.checkFn(ctx, tmpPath); err != nil {
		m.status.LastApplyOK = false
		m.status.LastError = err.Error()
		return Result{}, err
	}

	if got, rerr := os.ReadFile(tmpPath); rerr != nil || !bytes.Equal(got, b) {
		m.status.LastApplyOK = false
		m.status.LastError = "temporary config changed during check"
		return Result{}, fmt.Errorf("temporary config verification failed")
	}

	// Keep a same-filesystem rollback point until delivery of SIGHUP.
	previous := tmpPath + ".previous"
	prior := false
	if err := os.Link(m.configPath, previous); err == nil {
		defer os.Remove(previous)
		prior = true
	} else if !os.IsNotExist(err) {
		return Result{}, fmt.Errorf("snapshot current config: %w", err)
	}
	if err := os.Rename(tmpPath, m.configPath); err != nil {
		m.status.LastApplyOK = false
		m.status.LastError = err.Error()
		return Result{}, fmt.Errorf("atomic rename config: %w", err)
	}
	_ = os.Chmod(m.configPath, 0o600)
	if m.uid >= 0 && m.gid >= 0 {
		_ = os.Chown(m.configPath, m.uid, m.gid)
	}

	m.status.ApplyCount++
	m.status.ConfigPath = m.configPath
	m.status.DirectCIDRs = directCIDRs
	m.status.PrivateDomains = domains

	pid := m.pidFn()
	if pid <= 0 {
		// sing-box not running; it will read config.json on next start.
		m.lastHash = hash
		m.lastOK = true
		m.status.LastAppliedAt = time.Now().UTC()
		m.status.LastApplyOK = true
		m.status.LastError = ""
		return Result{Changed: true, Applied: true, Reloaded: false, Hash: hash}, nil
	}

	if !m.readyFn() {
		// sing-box process exists but hasn't bound its listener yet. Do NOT SIGHUP yet (its
		// signal handler may not be installed). Leave lastHash unchanged & ask caller to retry;
		// next retry sees listener up and SIGHUPs cleanly (or sing-box already read this config).
		msg := "config applied to disk (check passed); deferring SIGHUP until sing-box proxy listener is listening"
		m.status.LastApplyOK = true
		m.status.LastError = ""
		log.Printf("singbox: %s", msg)
		return Result{Changed: true, Applied: true, Reloaded: false, NeedRetry: true, Hash: hash}, nil
	}

	if err := m.reloadFn(pid); err != nil {
		msg := fmt.Sprintf("reload signal to pid %d failed: %v", pid, err)
		var undo error
		if prior {
			undo = os.Rename(previous, m.configPath)
		} else {
			undo = os.Remove(m.configPath)
		}
		if undo != nil {
			msg += fmt.Sprintf("; rollback failed: %v", undo)
		} else {
			msg += "; rolled back on disk"
		}
		m.status.LastApplyOK = false
		m.status.LastError = msg
		return Result{Changed: true, Applied: false, Reloaded: false, NeedRetry: true, Hash: hash}, fmt.Errorf("%s", msg)
	}

	m.lastHash = hash
	m.lastOK = true
	m.status.ReloadCount++
	m.status.LastAppliedAt = time.Now().UTC()
	m.status.LastApplyOK = true
	m.status.LastError = ""
	return Result{Changed: true, Applied: true, Reloaded: true, Hash: hash}, nil
}
