package vpn

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"netbox/internal/config"
)

func TestPeersMatch(t *testing.T) {
	peers := []WGPeer{{PublicKey: "a"}, {PublicKey: "b"}}
	for out, want := range map[string]bool{"b\na\n": true, "": false, "a": false, "a\nc": false, "a\na": false, "a\nb\nc": false} {
		if peersMatch(peers, out) != want {
			t.Errorf("peers %q: want %v", out, want)
		}
	}
}

// Requires a disposable network namespace, /dev/net/tun, wg and wireguard-go.
func TestWireGuardUserspaceRecovery(t *testing.T) {
	if os.Getenv("NETBOX_TEST_WIREGUARD") != "1" {
		t.Skip("requires isolated WireGuard environment")
	}
	s := config.DefaultSettings()
	s.RunDir = t.TempDir()
	s.Routing.Enabled = true
	const name = "nb-wg-test"
	s.VPN.WireGuard = config.WireGuardSettings{Enable: true, UseUserspace: true, InterfaceName: name, ConfigFile: filepath.Join(s.RunDir, "test.conf")}
	peer := b64key()
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.98.1.2/24\nMTU = 1380\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.80.0.0/16\n", b64key(), peer)
	if err := os.WriteFile(s.VPN.WireGuard.ConfigFile, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	w := newWireGuardAdapter(s)
	defer w.Stop(ctx)
	cfg, err := ParseWGConfig(conf)
	if err != nil {
		t.Fatal(err)
	}
	reconcile := func() int {
		t.Helper()
		if err := w.reconcileOnce(ctx); err != nil {
			t.Fatal(err)
		}
		st := w.Status(ctx)
		if st.State != "running" || st.PID <= 0 || len(st.CIDRs) != 1 || st.CIDRs[0] != "10.80.0.0/16" {
			t.Fatal(st)
		}
		if err := w.verifyConfig(ctx, name, cfg); err != nil {
			t.Fatal(err)
		}
		return st.PID
	}
	pid := reconcile()
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.wgProc.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("process did not exit")
	}
	if reconcile() == pid {
		t.Fatal("expected a new userspace process")
	}
	if err := w.ipCmd(ctx, "link", "set", name, "down"); err != nil {
		t.Fatal(err)
	}
	reconcile()
	if err := w.ipCmd(ctx, "addr", "flush", "dev", name); err != nil {
		t.Fatal(err)
	}
	reconcile()
	if _, err := runCommand(ctx, 5*time.Second, []string{s.WGBin, "set", name, "peer", peer, "remove"}, nil); err != nil {
		t.Fatal(err)
	}
	reconcile()
}
