// Package vpn implements pluggable VPN adapters (Tailscale, WireGuard, EasyTier, and
// declarative generic VPN integrations) managed by netboxd inside the container.
package vpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"netbox/internal/config"
)

type Status struct {
	Desired    bool     `json:"desired"`
	Managed    bool     `json:"managed"`
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	State      string   `json:"state"` // disabled, starting, running, degraded, stopped
	Detail     string   `json:"detail,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"`
	CIDRs      []string `json:"cidrs,omitempty"`
	PID        int      `json:"pid,omitempty"`
}

type Contribution struct {
	CIDRs          []string `json:"cidrs,omitempty"`
	PrivateDomains []string `json:"private_domains,omitempty"`
	PrivateDNS     []string `json:"private_dns,omitempty"`
}

type Adapter interface {
	Name() string
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	Status(ctx context.Context) Status
	Contribution(ctx context.Context) Contribution
}

// --- Secret-safe logging helpers ---

func redactString(s string, secrets ...string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "<redacted>")
		}
	}
	// Mask Tailscale auth keys (tskey-auth-... / tskey-...) if ever printed.
	fields := strings.Fields(s)
	if len(fields) > 0 {
		changed := false
		for i, f := range fields {
			if strings.HasPrefix(f, "tskey-") {
				fields[i] = "tskey-<redacted>"
				changed = true
			}
		}
		if changed {
			s = strings.Join(fields, " ")
		}
	}
	return s
}

type redactWriter struct {
	mu      *sync.Mutex
	tag     string
	secrets []string
	buf     []byte
}

func newRedactWriter(tag string, secrets ...string) *redactWriter {
	var mu sync.Mutex
	return &redactWriter{mu: &mu, tag: tag, secrets: secrets}
}

func (w *redactWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		idx := bytes.IndexByte(w.buf, '\n')
		if idx < 0 {
			if len(w.buf) > 8192 {
				line := redactString(string(w.buf), w.secrets...)
				log.Printf("[%s] %s", w.tag, line)
				w.buf = w.buf[:0]
			}
			break
		}
		line := strings.TrimRight(string(w.buf[:idx]), "\r")
		w.buf = w.buf[idx+1:]
		if line != "" {
			log.Printf("[%s] %s", w.tag, redactString(line, w.secrets...))
		}
	}
	return len(p), nil
}

// --- Child process group supervision ---

// managedProc supervises one child daemon in its own process group (Setpgid) so Stop
// cleanly terminates the daemon and any helper children without touching other processes.
type managedProc struct {
	mu   sync.Mutex
	cmd  *exec.Cmd
	done chan struct{}
}

func startManaged(name string, argv []string, env []string, dir string, stdout, stderr io.Writer) (*managedProc, error) {
	if len(argv) == 0 || argv[0] == "" {
		return nil, fmt.Errorf("%s: empty binary path", name)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Args[0] = argv[0]
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = append(os.Environ(), env...)
	if dir != "" {
		cmd.Dir = dir
	}
	if stdout != nil {
		cmd.Stdout = stdout
	}
	if stderr != nil {
		cmd.Stderr = stderr
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	mp := &managedProc{cmd: cmd, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		_ = err
		close(mp.done)
	}()
	log.Printf("vpn/%s: started pid=%d", name, cmd.Process.Pid)
	return mp, nil
}

func (mp *managedProc) PID() int {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	if mp.cmd == nil || mp.cmd.Process == nil {
		return 0
	}
	select {
	case <-mp.done:
		return 0
	default:
		return mp.cmd.Process.Pid
	}
}

func (mp *managedProc) Done() <-chan struct{} {
	return mp.done
}

func (mp *managedProc) Stop(ctx context.Context) error {
	mp.mu.Lock()
	pid := 0
	if mp.cmd != nil && mp.cmd.Process != nil {
		pid = mp.cmd.Process.Pid
	}
	mp.mu.Unlock()
	if pid <= 0 {
		return nil
	}
	select {
	case <-mp.done:
		return nil
	default:
	}
	pgid, err := syscall.Getpgid(pid)
	if err == nil && pgid > 1 {
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
	} else {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	select {
	case <-mp.done:
		return nil
	case <-time.After(5 * time.Second):
	}
	if err == nil && pgid > 1 {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	} else {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	select {
	case <-mp.done:
	case <-ctx.Done():
	}
	return nil
}

func runCommand(ctx context.Context, timeout time.Duration, argv []string, env []string) (string, error) {
	s, err := runCommandRaw(ctx, timeout, argv, env, false)
	return s, err
}

func runCommandStdout(ctx context.Context, timeout time.Duration, argv []string) (string, error) {
	return runCommandRaw(ctx, timeout, argv, nil, true)
}

func runCommandRaw(ctx context.Context, timeout time.Duration, argv []string, env []string, stdoutOnly bool) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), env...)
	var out []byte
	var err error
	if stdoutOnly {
		out, err = cmd.Output()
	} else {
		out, err = cmd.CombinedOutput()
	}
	s := strings.TrimSpace(string(out))
	if err != nil {
		if len(s) > 1000 {
			s = s[len(s)-1000:]
		}
		return s, fmt.Errorf("%s: %w (%s)", filepathBase(argv[0]), err, redactString(s))
	}
	return s, nil
}

func filepathBase(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	return s, nil
}

func sortedUnique(in []string) []string {
	m := map[string]struct{}{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			m[s] = struct{}{}
		}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func interfacesByPrefix(prefixes []string) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var names []string
	for _, it := range ifaces {
		for _, p := range prefixes {
			if p == "" || !strings.HasPrefix(it.Name, p) {
				continue
			}
			if p == "et" && strings.HasPrefix(it.Name, "eth") {
				continue
			}
			names = append(names, it.Name)
		}
	}
	return sortedUnique(names)
}

// --- Disabled and generic declarative adapters ---

type disabledAdapter struct{ name string }

func (d *disabledAdapter) Name() string                { return d.name }
func (d *disabledAdapter) Start(context.Context) error { return nil }
func (d *disabledAdapter) Stop(context.Context) error  { return nil }
func (d *disabledAdapter) Status(context.Context) Status {
	return Status{Name: d.name, Enabled: false, State: "disabled"}
}
func (d *disabledAdapter) Contribution(context.Context) Contribution { return Contribution{} }

// genericAdapter represents a declarative vpn.extra integration. Its daemon is started and
// supervised by systemd inside the container (net-box-vpn-<name>.service), while netwatch
// watches its interfacePrefixes and netboxd contributes staticCIDRs/privateDomains.
type genericAdapter struct {
	name   string
	cfg    config.VPNExtraSettings
	prefix []string
}

func (g *genericAdapter) Name() string                { return g.name }
func (g *genericAdapter) Start(context.Context) error { return nil }
func (g *genericAdapter) Stop(context.Context) error  { return nil }

func (g *genericAdapter) Status(context.Context) Status {
	prefs := g.prefix
	if len(prefs) == 0 {
		prefs = []string{g.name}
	}
	ifs := interfacesByPrefix(prefs)
	st := Status{Name: g.name, Enabled: g.cfg.Enable, Interfaces: ifs}
	if !g.cfg.Enable {
		st.State = "disabled"
		return st
	}
	st.CIDRs = append([]string(nil), g.cfg.StaticCIDRs...)
	if len(ifs) > 0 {
		st.State = "running"
		st.Detail = "interface(s) discovered via Netlink"
	} else if len(g.cfg.StaticCIDRs) > 0 || len(g.cfg.InterfacePrefixes) == 0 {
		st.State = "configured"
		st.Detail = "managed by declarative systemd unit; static CIDRs/domains active"
	} else {
		st.State = "starting"
		st.Detail = "waiting for interface prefix " + strings.Join(prefs, ",")
	}
	return st
}

func (g *genericAdapter) Contribution(context.Context) Contribution {
	if !g.cfg.Enable {
		return Contribution{}
	}
	return Contribution{CIDRs: g.cfg.StaticCIDRs, PrivateDomains: g.cfg.PrivateDomains}
}

// --- Manager ---

type Manager struct {
	paused          map[string]bool
	ctx             context.Context
	path, systemctl string
	mu              sync.Mutex
	adapters        []Adapter
	started         bool
}

func NewManager(s config.Settings) *Manager {
	m := &Manager{paused: map[string]bool{}, path: filepath.Join(s.DataDir, "paused-vpns.json"), systemctl: s.SystemctlBin}

	if s.VPN.Tailscale.Enable {
		m.adapters = append(m.adapters, newTailscaleAdapter(s))
	} else {
		m.adapters = append(m.adapters, &disabledAdapter{name: "tailscale"})
	}

	if s.VPN.WireGuard.Enable {
		m.adapters = append(m.adapters, newWireGuardAdapter(s))
	} else {
		m.adapters = append(m.adapters, &disabledAdapter{name: "wireguard"})
	}

	if s.VPN.EasyTier.Enable {
		m.adapters = append(m.adapters, newEasyTierAdapter(s))
	} else {
		m.adapters = append(m.adapters, &disabledAdapter{name: "easytier"})
	}

	extraNames := make([]string, 0, len(s.VPN.Extra))
	for name := range s.VPN.Extra {
		extraNames = append(extraNames, name)
	}
	sort.Strings(extraNames)
	for _, name := range extraNames {
		cfg := s.VPN.Extra[name]
		prefs := append([]string(nil), cfg.InterfacePrefixes...)
		if len(prefs) == 0 {
			prefs = []string{name}
		}
		m.adapters = append(m.adapters, &genericAdapter{name: name, cfg: cfg, prefix: prefs})
	}
	return m
}

func (m *Manager) StartAll(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return nil
	}
	m.started = true
	m.ctx = ctx
	var errs []error
	for _, a := range m.adapters {
		if m.paused[a.Name()] {
			if g, ok := a.(*genericAdapter); ok && g.cfg.Managed && g.cfg.Enable {
				if err := m.switchAdapter(ctx, a, false); err != nil {
					errs = append(errs, err)
				}
			}
			continue
		}
		if err := a.Start(ctx); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) StopAll(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.started = false
	for i := len(m.adapters) - 1; i >= 0; i-- {
		if err := m.adapters[i].Stop(ctx); err != nil {
			log.Printf("vpn/%s: stop error: %v", m.adapters[i].Name(), err)
		}
	}
}

func (m *Manager) Statuses(ctx context.Context) []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	adapters := m.adapters
	out := make([]Status, 0, len(adapters))
	for _, a := range adapters {
		st := a.Status(ctx)
		st.Desired = st.Enabled && !m.paused[a.Name()]
		st.Managed = st.Enabled
		if g, ok := a.(*genericAdapter); ok {
			st.Managed = g.cfg.Managed && st.Enabled
		}
		if st.Enabled && !st.Desired {
			st.State = "stopped"
			st.Detail = "paused by operator"
		}
		out = append(out, st)
	}
	return out
}

// Contributions returns per-adapter extra CIDR and private domain/DNS hints.
func (m *Manager) Contributions(ctx context.Context) []Contribution {
	m.mu.Lock()
	defer m.mu.Unlock()
	adapters := m.adapters
	out := make([]Contribution, 0, len(adapters))
	for _, a := range adapters {
		c := a.Contribution(ctx)
		if len(c.CIDRs) > 0 || len(c.PrivateDomains) > 0 {
			out = append(out, c)
		}
	}
	return out
}
