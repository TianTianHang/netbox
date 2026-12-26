package singbox

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Run only inside an otherwise empty disposable network namespace.
func TestInnerGuardLinuxPolicy(t *testing.T) {
	if os.Getenv("NETBOX_TEST_NETLINK") != "1" {
		t.Skip("requires isolated network namespace")
	}
	ip := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	ip("link", "add", "nb-tun", "type", "dummy")
	defer exec.Command("ip", "link", "del", "nb-tun").Run()
	ip("link", "set", "nb-tun", "up")
	ip("rule", "add", "priority", "1805", "fwmark", "1009", "table", "1805")
	defer exec.Command("ip", "rule", "del", "priority", "1805", "fwmark", "1009", "table", "1805").Run()
	g := NewInnerGuard("systemctl", "ip", "nft", "tun")
	g.runCmd = func(ctx context.Context, argv ...string) (string, error) {
		if argv[0] == "ip" {
			return g.execCmd(ctx, argv...)
		}
		return "", nil // both services active and nft table present
	}
	for _, lost := range []string{"route and rule", "rule only"} {
		if repaired, err := g.CheckOnce(context.Background()); err != nil || !repaired {
			t.Fatalf("%s: %v %v", lost, repaired, err)
		}
		if repaired, err := g.CheckOnce(context.Background()); err != nil || repaired {
			t.Fatalf("not stable: %v %v", repaired, err)
		}
		if !strings.Contains(ip("rule", "show"), "1805:") {
			t.Fatal("lost external rule")
		}
		ip("rule", "del", "priority", "805", "fwmark", "805", "table", "805", "protocol", "197")
	}
}
