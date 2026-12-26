package vpn

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"netbox/internal/config"
)

type WireGuardAdapter struct {
	s      config.Settings
	worker sync.WaitGroup

	mu            sync.Mutex
	wgProc        *managedProc
	cancel        context.CancelFunc
	lastHash      string
	appliedRoutes []string
	st            Status
}

func newWireGuardAdapter(s config.Settings) *WireGuardAdapter {
	return &WireGuardAdapter{
		s: s,
		st: Status{
			Name:       "wireguard",
			Enabled:    true,
			State:      "starting",
			Interfaces: []string{s.VPN.WireGuard.InterfaceName},
		},
	}
}

func (w *WireGuardAdapter) Name() string { return "wireguard" }

func (w *WireGuardAdapter) Status(context.Context) Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.st
}

func (w *WireGuardAdapter) Contribution(context.Context) Contribution {
	w.mu.Lock()
	defer w.mu.Unlock()
	return Contribution{CIDRs: append([]string(nil), w.appliedRoutes...)}
}

func (w *WireGuardAdapter) ipCmd(ctx context.Context, args ...string) error {
	argv := append([]string{w.s.IPBin}, args...)
	_, err := runCommand(ctx, 10*time.Second, argv, nil)
	return err
}

func (w *WireGuardAdapter) linkExists(ctx context.Context, ifName string) bool {
	return w.ipCmd(ctx, "link", "show", "dev", ifName) == nil
}

// The runtime index survives a netboxd restart, but not a new container.
// Refuse a same-name interface created by another daemon.
func (w *WireGuardAdapter) checkOwnership(name string, created bool) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	path := filepath.Join(w.s.RunDir, "wg-owner")
	want := name + "/" + strconv.Itoa(iface.Index)
	if created {
		return os.WriteFile(path, []byte(want), 0600)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		return fmt.Errorf("WireGuard interface %s is not owned by net-box", name)
	}
	return nil
}

func (w *WireGuardAdapter) Start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	w.mu.Lock()
	w.cancel = cancel
	w.mu.Unlock()

	w.worker.Add(1)
	go func() {
		defer w.worker.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		// Initial immediate attempt, then retry every 5s until configured, then light health checks.
		for {
			if err := w.reconcileOnce(runCtx); err != nil && runCtx.Err() == nil {
				w.mu.Lock()
				w.st.State = "degraded"
				w.st.Detail = err.Error()
				if w.wgProc != nil {
					w.st.PID = w.wgProc.PID()
				}
				w.mu.Unlock()
				log.Printf("vpn/wireguard: reconcile: %v", err)
			}
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return nil
}

func (w *WireGuardAdapter) Stop(ctx context.Context) error {
	w.mu.Lock()
	cancel := w.cancel
	w.cancel = nil
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	w.worker.Wait()
	w.mu.Lock()
	proc := w.wgProc
	w.wgProc = nil
	w.lastHash = ""
	w.mu.Unlock()
	if proc != nil {
		_ = proc.Stop(ctx)
	}
	if !w.s.VPN.WireGuard.UseUserspace && w.checkOwnership(w.s.VPN.WireGuard.InterfaceName, false) == nil {
		if err := w.ipCmd(ctx, "link", "del", "dev", w.s.VPN.WireGuard.InterfaceName); err != nil {
			return err
		}
		_ = os.Remove(filepath.Join(w.s.RunDir, "wg-owner"))
	}
	w.mu.Lock()
	w.st.State = "stopped"
	w.st.PID = 0
	w.mu.Unlock()
	return nil
}

func (w *WireGuardAdapter) ensureUserspaceProc(ctx context.Context, ifName string) error {
	w.mu.Lock()
	proc := w.wgProc
	if proc != nil && proc.PID() != 0 {
		w.mu.Unlock()
		return w.checkOwnership(ifName, false)
	}
	w.mu.Unlock()

	if w.linkExists(ctx, ifName) {
		return fmt.Errorf("refusing to take over existing userspace interface %s", ifName)
	}
	logPath := filepath.Join(w.s.RunDir, "wireguard-go.log")
	_ = os.MkdirAll(w.s.RunDir, 0o755)
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	np, err := startManaged("wireguard-go", []string{w.s.WireGuardGoBin, "-f", ifName}, nil, "", lf, lf)
	_ = lf.Close() // child inherited fd
	if err != nil {
		return fmt.Errorf("start wireguard-go: %w", err)
	}
	w.mu.Lock()
	// A new TUN has no configuration, even if the input file is unchanged.
	w.lastHash = ""
	w.st.State, w.st.Detail, w.st.PID = "starting", "waiting for userspace WireGuard", np.PID()
	w.wgProc = np
	w.mu.Unlock()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if w.linkExists(ctx, ifName) {
			if err := w.checkOwnership(ifName, true); err != nil {
				_ = np.Stop(ctx)
				return err
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-np.Done():
			return fmt.Errorf("wireguard-go exited early (see %s)", logPath)
		case <-time.After(200 * time.Millisecond):
		}
	}
	_ = np.Stop(ctx)
	return fmt.Errorf("wireguard-go TUN %s not created within 10s", ifName)
}

// Verify the applied configuration separately from reachability. An idle
// WireGuard peer need not have a recent handshake.
func (w *WireGuardAdapter) verifyConfig(ctx context.Context, name string, cfg *WGConfig) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	if iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("%s is down", name)
	}
	if cfg.MTU > 0 && iface.MTU != cfg.MTU {
		return fmt.Errorf("%s MTU mismatch", name)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return err
	}
	have := make(map[string]bool)
	for _, a := range addrs {
		have[a.String()] = true
	}
	for _, addr := range cfg.Address {
		prefix, err := netip.ParsePrefix(addr)
		if err != nil || !have[prefix.String()] {
			return fmt.Errorf("%s missing address %s", name, addr)
		}
	}
	out, err := runCommandStdout(ctx, 5*time.Second, []string{w.s.WGBin, "show", name, "peers"})
	if err != nil {
		return err
	}
	if !peersMatch(cfg.Peers, out) {
		return fmt.Errorf("%s peer set mismatch", name)
	}
	if w.s.VPN.WireGuard.UseUserspace && (w.wgProc == nil || w.wgProc.PID() == 0) {
		return fmt.Errorf("wireguard-go exited")
	}
	return nil
}

func peersMatch(want []WGPeer, out string) bool {
	keys := strings.Fields(out)
	if len(keys) != len(want) {
		return false
	}
	have := make(map[string]bool, len(keys))
	for _, k := range keys {
		have[k] = true
	}
	for _, p := range want {
		if !have[p.PublicKey] {
			return false
		}
		delete(have, p.PublicKey)
	}
	return true
}

func (w *WireGuardAdapter) reconcileOnce(ctx context.Context) error {
	ifName := w.s.VPN.WireGuard.InterfaceName
	if ifName == "" {
		ifName = "wg0"
	}
	b, err := os.ReadFile(w.s.VPN.WireGuard.ConfigFile)
	if err != nil {
		w.mu.Lock()
		w.st.State = "degraded"
		w.st.Detail = fmt.Sprintf("read configFile %s: %v", w.s.VPN.WireGuard.ConfigFile, err)
		w.mu.Unlock()
		return err
	}
	cfg, err := ParseWGConfig(string(b))
	if err != nil {
		w.mu.Lock()
		w.st.State = "degraded"
		w.st.Detail = err.Error()
		w.mu.Unlock()
		return err
	}
	sig := string(b)

	if !w.s.VPN.WireGuard.UseUserspace {
		if !w.linkExists(ctx, ifName) {
			if err := w.ipCmd(ctx, "link", "add", ifName, "type", "wireguard"); err != nil {
				msg := fmt.Sprintf("kernel WireGuard unavailable: %v (set services.net-box.vpn.wireguard.useUserspace = true on kernels without CONFIG_WIREGUARD)", err)
				w.mu.Lock()
				w.st.State = "degraded"
				w.st.Detail = msg
				w.mu.Unlock()
				return fmt.Errorf("%s", msg)
			}
			if err := w.checkOwnership(ifName, true); err != nil {
				return err
			}
			w.lastHash = ""
		} else if err := w.checkOwnership(ifName, false); err != nil {
			return err
		}
	} else {
		if err := w.ensureUserspaceProc(ctx, ifName); err != nil {
			w.mu.Lock()
			w.st.State = "degraded"
			w.st.Detail = err.Error()
			w.mu.Unlock()
			return err
		}
	}

	needFullApply := sig != w.lastHash
	if !needFullApply {
		if err := w.verifyConfig(ctx, ifName, cfg); err != nil {
			w.mu.Lock()
			w.st.State, w.st.Detail = "degraded", err.Error()
			w.mu.Unlock()
			needFullApply = true
		}
	}
	if needFullApply {
		// Never cache a partial apply. Retain learned prefixes for protection.
		w.lastHash = ""
		oldRoutes := append([]string(nil), w.appliedRoutes...)
		// 1. Apply native wg key/peer config via 0600 temp file in runtime tmpfs (deleted immediately).
		if err := os.MkdirAll(w.s.RunDir, 0o755); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(w.s.RunDir, "wg-setconf-*.conf")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		_ = tmp.Chmod(0o600)
		_, werr := tmp.WriteString(BuildSetconf(cfg))
		cerr := tmp.Close()
		defer os.Remove(tmpName)
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
		if _, err := runCommand(ctx, 10*time.Second, []string{w.s.WGBin, "setconf", ifName, tmpName}, nil); err != nil {
			// wg diagnostics can quote lines from the secret-bearing file.
			return fmt.Errorf("wg setconf failed for %s", ifName)
		}
		os.Remove(tmpName) // delete secret-bearing file immediately after setconf

		// 2. Apply addresses (never write DNS from config to resolv.conf).
		if err := w.ipCmd(ctx, "addr", "flush", "dev", ifName); err != nil {
			return err
		}
		for _, addr := range cfg.Address {
			if strings.Contains(addr, ":") {
				if err := w.ipCmd(ctx, "-6", "addr", "add", addr, "dev", ifName); err != nil {
					return fmt.Errorf("add address %s: %w", addr, err)
				}
			} else if err := w.ipCmd(ctx, "addr", "add", addr, "dev", ifName); err != nil {
				return fmt.Errorf("add address %s: %w", addr, err)
			}
		}
		if cfg.MTU > 0 {
			if err := w.ipCmd(ctx, "link", "set", "dev", ifName, "mtu", strconv.Itoa(cfg.MTU)); err != nil {
				return err
			}
		}
		if err := w.ipCmd(ctx, "link", "set", "dev", ifName, "up"); err != nil {
			return err
		}

		// 3. Add AllowedIPs routes EXCEPT default routes (protects container default route & anti-loop).
		wantRoutes := map[string]struct{}{}
		for _, p := range cfg.Peers {
			for _, c := range p.AllowedIPs {
				ones := 0
				_, n, _ := net.ParseCIDR(c)
				if n != nil {
					ones, _ = n.Mask.Size()
				}
				if ones < 8 || n == nil || n.IP.To4() == nil {
					log.Printf("vpn/wireguard: skipping default AllowedIPs %s in kernel routes (protects container default route; sing-box routing handles selection)", c)
					continue
				}
				wantRoutes[n.String()] = struct{}{}
			}
		}
		if w.s.Routing.Enabled {
			oldRoutes = nil
		}
		for _, old := range oldRoutes {
			if _, keep := wantRoutes[old]; !keep {
				_ = w.ipCmd(ctx, "route", "del", old, "dev", ifName)
			}
		}
		var applied []string
		for c := range wantRoutes {
			if w.s.Routing.Enabled {
				applied = append(applied, c)
				continue
			}
			args := []string{"route", "replace", c, "dev", ifName}
			if strings.Contains(c, ":") {
				args = append([]string{"-6"}, args...)
			}
			if err := w.ipCmd(ctx, args...); err != nil {
				return fmt.Errorf("route replace %s: %w", c, err)
			}
			applied = append(applied, c)
		}

		if err := w.verifyConfig(ctx, ifName, cfg); err != nil {
			return err
		}
		w.mu.Lock()
		w.lastHash = sig
		w.appliedRoutes = sortedUnique(applied)
		w.st.Interfaces = []string{ifName}
		w.st.CIDRs = append([]string(nil), w.appliedRoutes...)
		w.mu.Unlock()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.st.State = "running"
	w.st.Detail = fmt.Sprintf("configured via %s (%s): %d peer(s), %d non-default route(s)", modeLabel(w.s.VPN.WireGuard.UseUserspace), ifName, len(cfg.Peers), len(w.appliedRoutes))
	if proc := w.wgProc; proc != nil {
		w.st.PID = proc.PID()
	}
	return nil
}

func modeLabel(userspace bool) string {
	if userspace {
		return "wireguard-go userspace"
	}
	return "kernel wireguard"
}
