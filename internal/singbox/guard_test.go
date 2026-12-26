package singbox

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestInnerGuardRouteRepairDoesNotRestartNetboxNet(t *testing.T) {
	g := NewInnerGuard("systemctl", "ip", "nft", "tun")
	activeSB, activeNet, missingRoute, missingRule := true, true, false, false
	restartCalls := 0
	routeReplaceCalls := 0

	g.runCmd = func(_ context.Context, argv ...string) (string, error) {
		s := strings.Join(argv, " ")
		switch {
		case strings.Contains(s, "is-active") && strings.Contains(s, "sing-box.service"):
			if activeSB {
				return "active\n", nil
			}
			return "inactive\n", errors.New("exit 3")
		case strings.Contains(s, "is-active") && strings.Contains(s, "net-box-net.service"):
			if activeNet {
				return "active\n", nil
			}
			return "inactive\n", errors.New("exit 3")
		case strings.Contains(s, "list table inet netbox-in"):
			return "table inet netbox-in {}", nil
		case strings.Contains(s, "route show table 805"):
			if missingRoute {
				return "", nil
			}
			return "default dev nb-tun\n", nil
		case strings.Contains(s, "route add default dev nb-tun table 805"):
			routeReplaceCalls++
			missingRoute = false
			return "", nil
		case strings.Contains(s, "rule show"):
			if missingRule {
				return "1805:\tfrom all fwmark 0x3f1 lookup 1805\n0:\tfrom all lookup local\n32766:\tfrom all lookup main\n", nil
			}
			return "805:\tfrom all fwmark 0x325 lookup 805\n", nil
		case strings.Contains(s, "rule add priority 805 fwmark 805 table 805"):
			missingRule = false
			return "", nil
		case strings.Contains(s, "restart net-box-net.service"):
			restartCalls++
			return "", nil
		}
		return "", nil
	}

	// Healthy: no repair
	if r, err := g.CheckOnce(context.Background()); r || err != nil {
		t.Fatalf("healthy inner should not repair: r=%v err=%v", r, err)
	}

	// Route lost on SIGHUP TUN recreation: repaired directly, net-box-net NEVER restarted
	missingRoute = true
	missingRule = true
	r, err := g.CheckOnce(context.Background())
	if !r || err != nil || missingRoute || missingRule {
		t.Fatalf("expected direct route repair, got r=%v missingRoute=%v missingRule=%v err=%v", r, missingRoute, missingRule, err)
	}
	if restartCalls != 0 || routeReplaceCalls != 1 {
		t.Fatalf("expected 0 restarts and 1 route add, got restarts=%d replaces=%d", restartCalls, routeReplaceCalls)
	}

	// Loss of just the rule must not trigger a route add or service restart.
	missingRule = true
	if repaired, err := g.CheckOnce(context.Background()); !repaired || err != nil || missingRule || routeReplaceCalls != 1 || restartCalls != 0 {
		t.Fatalf("rule-only repair failed: repaired=%v err=%v", repaired, err)
	}
	if repaired, err := g.CheckOnce(context.Background()); repaired || err != nil {
		t.Fatal("repair must be idempotent")
	}

	// Repeated consecutive route losses also repair immediately (no 4s restart backoff on direct route repair)
	missingRoute = true
	if r2, _ := g.CheckOnce(context.Background()); !r2 || routeReplaceCalls != 2 || restartCalls != 0 {
		t.Fatalf("immediate consecutive route repair should not be rate-limited: r2=%v replaces=%d restarts=%d", r2, routeReplaceCalls, restartCalls)
	}

	// net-box-net inactive (intentional fail-open): must NEVER touch routes or restart
	missingRoute = true
	activeNet = false
	if r3, _ := g.CheckOnce(context.Background()); r3 || routeReplaceCalls != 2 || restartCalls != 0 {
		t.Fatal("guard must not touch inner routes when net-box-net is not active")
	}
	activeNet, activeSB = true, false
	if r4, _ := g.CheckOnce(context.Background()); r4 || routeReplaceCalls != 2 || restartCalls != 0 {
		t.Fatal("guard must not touch inner routes when sing-box is not active")
	}
}

func TestInnerGuardRestartsNetboxNetOnlyWhenNftMissing(t *testing.T) {
	g := NewInnerGuard("systemctl", "ip", "nft", "tun")
	missingNft := false
	restartCalls := 0
	g.runCmd = func(_ context.Context, argv ...string) (string, error) {
		s := strings.Join(argv, " ")
		switch {
		case strings.Contains(s, "is-active"):
			return "active\n", nil
		case strings.Contains(s, "list table inet netbox-in"):
			if missingNft {
				return "", errors.New("no such table")
			}
			return "table inet netbox-in {}", nil
		case strings.Contains(s, "route show table 805"):
			return "default dev nb-tun\n", nil
		case strings.Contains(s, "restart net-box-net.service"):
			restartCalls++
			missingNft = false
			return "", nil
		}
		return "", nil
	}

	missingNft = true
	if r, err := g.CheckOnce(context.Background()); !r || err != nil || restartCalls != 1 {
		t.Fatalf("missing nft table should trigger one net-box-net restart, got r=%v err=%v restarts=%d", r, err, restartCalls)
	}
	missingNft = true
	if r, _ := g.CheckOnce(context.Background()); r || restartCalls != 1 {
		t.Fatalf("second nft restart within 4s must be rate-limited: r=%v restarts=%d", r, restartCalls)
	}
}

func TestInnerGuardTproxyChecksAndRepairsTable804(t *testing.T) {
	g := NewInnerGuard("systemctl", "ip", "nft", "tproxy")
	missingRoute := false
	sawReplace804 := false
	g.runCmd = func(_ context.Context, argv ...string) (string, error) {
		s := strings.Join(argv, " ")
		switch {
		case strings.Contains(s, "is-active"):
			return "active\n", nil
		case strings.Contains(s, "list table inet netbox-in"):
			return "table inet netbox-in {}", nil
		case strings.Contains(s, "rule show"):
			return "804:\tfrom all fwmark 0x324 lookup 804 proto 197\n", nil
		case strings.Contains(s, "route show table 804"):
			if missingRoute {
				return "", nil
			}
			return "local 0.0.0.0/0 dev lo\n", nil
		case strings.Contains(s, "route add local 0.0.0.0/0 dev lo table 804"):
			sawReplace804 = true
			missingRoute = false
			return "", nil
		}
		return "", nil
	}
	if _, err := g.CheckOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sawReplace804 {
		t.Fatal("healthy tproxy should not replace route")
	}
	missingRoute = true
	if r, err := g.CheckOnce(context.Background()); !r || err != nil || !sawReplace804 {
		t.Fatalf("tproxy missing local route must be repaired in table 804: r=%v err=%v", r, err)
	}
}

func TestInnerGuardRuleConflictAndErrors(t *testing.T) {
	for _, failure := range []string{"conflict", "rule show", "rule add"} {
		t.Run(failure, func(t *testing.T) {
			g := NewInnerGuard("systemctl", "ip", "nft", "tun")
			g.runCmd = func(_ context.Context, argv ...string) (string, error) {
				s := strings.Join(argv, " ")
				switch {
				case strings.Contains(s, failure):
					return "", errors.New("failed")
				case strings.Contains(s, "rule show") && failure == "conflict":
					return "805: from all lookup 1200", nil
				case strings.Contains(s, "route show"):
					return "default dev nb-tun", nil
				case strings.Contains(s, "add"):
					t.Fatalf("unexpected mutation: %s", s)
				}
				return "", nil
			}
			if repaired, err := g.CheckOnce(context.Background()); repaired || err == nil {
				t.Fatalf("false success: %v %v", repaired, err)
			}
		})
	}
}
