package singbox

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strconv"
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

// Match the entire priority field. A lease such as 1805 must never
// satisfy priority 805. Leave an unrelated rule at our priority alone.
func innerRulePresent(rules, tableNum string) (bool, error) {
	for _, line := range strings.Split(rules, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != tableNum+":" {
			continue
		}
		if len(f) >= 7 && f[1] == "from" && f[2] == "all" && f[3] == "fwmark" && f[5] == "lookup" && f[6] == tableNum {
			mark, err := strconv.ParseUint(f[4], 0, 32)
			if err == nil && strconv.FormatUint(mark, 10) == tableNum {
				return true, nil
			}
		}
		return false, fmt.Errorf("unexpected rule at priority %s: %s", tableNum, line)
	}
	return false, nil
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

	// Policy rules and routes are separate kernel objects. Check both
	// even when the TUN route has survived a reload.
	if _, nftErr := run(ctx, g.nftBin, "list", "table", "inet", "netbox-in"); nftErr == nil {
		rules, err := run(ctx, g.ipBin, "-4", "rule", "show")
		if err != nil {
			return false, fmt.Errorf("list policy rules: %w", err)
		}
		present, err := innerRulePresent(rules, tableNum)
		if err != nil {
			return false, err
		}
		out, rerr := run(ctx, g.ipBin, "route", "show", "table", tableNum)
		if !g.routePresent(out, rerr) {
			if out, err := run(ctx, g.routeAddArgv(tableNum)...); err != nil {
				return false, fmt.Errorf("restore route in table %s: %w (%s)", tableNum, err, strings.TrimSpace(out))
			}
			repaired = true
		}
		if !present {
			if out, err := run(ctx, g.ipBin, "rule", "add", "priority", tableNum, "fwmark", tableNum, "table", tableNum, "protocol", "197"); err != nil {
				return false, fmt.Errorf("restore rule %s: %w (%s)", tableNum, err, strings.TrimSpace(out))
			}
			repaired = true
		}
		if repaired {
			log.Printf("singbox inner-guard: restored inner routing for table %s directly (no net-box-net restart)", tableNum)
		}
		return repaired, nil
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
