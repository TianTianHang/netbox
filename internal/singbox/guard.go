package singbox

import (
	"context"
	"log"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// InnerGuard keeps container-internal interception policy routes and nftables rules
// intact across sing-box hot reloads (SIGHUP).
//
// Why this exists: sing-box recreates its TUN device nb-tun on SIGHUP. The Linux kernel
// deletes policy routing table routes bound to the old ifindex (table 805 default dev nb-tun),
// while net-box-net.service is a oneshot BindsTo sing-box.service and therefore does not rerun
// on SIGHUP. InnerGuard detects that loss and idempotently repairs the route directly
// (`ip route add default dev nb-tun table 805`) WITHOUT restarting net-box-net.service
// (restarting net-box-net would tear down netbox-in and cause a host-wide fail-open blip).
// Only if the netbox-in nftables table itself is missing does InnerGuard fall back to
// restarting net-box-net.service (rate-limited). Meanwhile a companion ip-rule blackhole
// installed by net-box-net prevents marked packets from falling through to the main table
// while table 805 is momentarily empty.
//
// Safety invariants:
//   - Only acts when BOTH sing-box.service and net-box-net.service report active. If an operator
//     stops net-box-net or sing-box crashes (BindsTo tears down net-box-net), InnerGuard never
//     interferes with intentional fail-open.
//   - Never touches host networking (runs inside container netns).
type InnerGuard struct {
	systemctlBin    string
	ipBin           string
	nftBin          string
	transparentMode string

	mu          sync.Mutex
	boostUntil  time.Time
	lastAttempt time.Time

	runCmd func(ctx context.Context, argv ...string) (string, error)
}

func NewInnerGuard(systemctlBin, ipBin, nftBin, transparentMode string) *InnerGuard {
	if systemctlBin == "" {
		systemctlBin = "systemctl"
	}
	if ipBin == "" {
		ipBin = "ip"
	}
	if nftBin == "" {
		nftBin = "nft"
	}
	return &InnerGuard{
		systemctlBin:    systemctlBin,
		ipBin:           ipBin,
		nftBin:          nftBin,
		transparentMode: transparentMode,
	}
}

func (g *InnerGuard) execCmd(ctx context.Context, argv ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, argv[0], argv[1:]...).CombinedOutput()
	return string(out), err
}

func (g *InnerGuard) tableNum() string {
	if g.transparentMode != "tun" {
		return "804"
	}
	return "805"
}

func (g *InnerGuard) routePresent(out string, err error) bool {
	if err != nil {
		return false
	}
	if g.transparentMode != "tun" {
		return strings.Contains(out, "local")
	}
	return strings.Contains(out, "nb-tun")
}

func (g *InnerGuard) routeAddArgv(tableNum string) []string {
	if g.transparentMode != "tun" {
		return []string{g.ipBin, "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", tableNum, "proto", "197"}
	}
	return []string{g.ipBin, "route", "add", "default", "dev", "nb-tun", "table", tableNum, "proto", "197"}
}

// Kick schedules a short high-frequency check window (e.g. right after SIGHUP) because
// sing-box applies reload asynchronously.
func (g *InnerGuard) Kick() {
	g.mu.Lock()
	g.boostUntil = time.Now().Add(5 * time.Second)
	g.mu.Unlock()
}

// CheckOnce verifies inner state and repairs it if needed. Exported for deterministic unit tests.
func (g *InnerGuard) CheckOnce(ctx context.Context) (repaired bool, err error) {
	run := g.runCmd
	if run == nil {
		run = g.execCmd
	}

	if _, err := run(ctx, g.systemctlBin, "is-active", "--quiet", "sing-box.service"); err != nil {
		return false, nil
	}
	if _, err := run(ctx, g.systemctlBin, "is-active", "--quiet", "net-box-net.service"); err != nil {
		return false, nil
	}

	tableNum := g.tableNum()

	// Fast path: nftables interception table still present. Only policy route needs restoring.
	if _, nftErr := run(ctx, g.nftBin, "list", "table", "inet", "netbox-in"); nftErr == nil {
		out, rerr := run(ctx, g.ipBin, "route", "show", "table", tableNum)
		if g.routePresent(out, rerr) {
			return false, nil
		}

		// TUN may not be recreated yet; retry on the next tick. Non-disruptive and not
		// rate-limited by the 4s full-restart backoff.
		if _, rerr := run(ctx, g.routeAddArgv(tableNum)...); rerr != nil {
			return false, nil
		}
		if rules, err := run(ctx, g.ipBin, "rule", "show"); err == nil && !strings.Contains(rules, tableNum+":") {
			_, _ = run(ctx, g.ipBin, "rule", "add", "priority", tableNum, "fwmark", tableNum, "table", tableNum, "protocol", "197")
		}
		log.Printf("singbox inner-guard: restored inner policy route in table %s directly (no net-box-net restart)", tableNum)
		return true, nil
	}

	// Fallback: netbox-in nftables table itself is missing -> full net-box-net restart (4s rate-limited).
	g.mu.Lock()
	if time.Since(g.lastAttempt) < 4*time.Second {
		g.mu.Unlock()
		return false, nil
	}
	g.lastAttempt = time.Now()
	g.mu.Unlock()

	_, _ = run(ctx, g.systemctlBin, "reset-failed", "net-box-net.service")
	if out, err := run(ctx, g.systemctlBin, "restart", "net-box-net.service"); err != nil {
		return false, err
	} else {
		log.Printf("singbox inner-guard: restored missing netbox-in ruleset via net-box-net restart (%s)", strings.TrimSpace(out))
	}
	return true, nil
}

// Run loops until ctx is done: 1s steady-state period, 100ms burst period during post-SIGHUP boost window.
func (g *InnerGuard) Run(ctx context.Context) {
	t := time.NewTimer(300 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := g.CheckOnce(ctx); err != nil {
				log.Printf("singbox inner-guard: repair attempt failed: %v", err)
			}
			interval := time.Second
			g.mu.Lock()
			if time.Now().Before(g.boostUntil) {
				interval = 100 * time.Millisecond
			}
			g.mu.Unlock()
			t.Reset(interval)
		}
	}
}
