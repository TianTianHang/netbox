package netwatch

import (
	"context"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMatchPrefixNeverMatchesEth0ForEasyTier(t *testing.T) {
	prefs := DefaultPrefixes()
	cases := map[string]string{
		"tailscale0": "tailscale",
		"wg0":        "wg",
		"wg-foo":     "wg",
		"et0":        "et",
		"et1":        "et",
		"eth0":       "", // critical: container uplink must never be treated as EasyTier et*
		"lo":         "",
	}
	for name, want := range cases {
		if got := MatchPrefix(name, prefs); got != want {
			t.Errorf("MatchPrefix(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestBuildSnapshotTablesAndFiltering(t *testing.T) {
	links := []rawLink{
		{Index: 1, Name: "lo", Up: true, Addrs: []string{"127.0.0.1/8"}},
		{Index: 2, Name: "eth0", Up: true, Addrs: []string{"10.233.1.2/30"}},
		{Index: 10, Name: "tailscale0", Up: true},
		{Index: 11, Name: "wg0", Up: true, Addrs: []string{"10.8.0.2/32"}},
		{Index: 12, Name: "et0", Up: true, Addrs: []string{"10.144.144.1/24"}},
	}
	routes := []rawRoute{
		{Table: 52, LinkIndex: 10, Type: unix.RTN_UNICAST, Dst: "100.64.7.7/32"},
		{Table: 52, LinkIndex: 10, Type: unix.RTN_UNICAST, Dst: "192.168.50.0/24"},
		{Table: 52, LinkIndex: 10, Type: unix.RTN_UNICAST, Dst: "0.0.0.0/0"}, // default route must be skipped
		{Table: 254, LinkIndex: 11, Type: unix.RTN_UNICAST, Dst: "10.99.0.0/24"},
		{Table: 254, LinkIndex: 11, Type: unix.RTN_UNICAST, Dst: "0.0.0.0/0"}, // default route must be skipped
		{Table: 254, LinkIndex: 2, Type: unix.RTN_UNICAST, Dst: "10.233.1.0/30"},
		{Table: 255, LinkIndex: 11, Type: unix.RTN_LOCAL, Dst: "10.8.0.2/32"},
	}
	s := BuildSnapshot(DefaultPrefixes(), links, routes, time.Unix(1000, 0))
	if len(s.Interfaces) != 3 {
		t.Fatalf("expected 3 VPN interfaces, got %+v", s.Interfaces)
	}
	want := map[string]bool{
		"100.64.7.7/32":   true,
		"192.168.50.0/24": true,
		"10.99.0.0/24":    true,
		"10.144.144.0/24": true,
	}
	got := map[string]bool{}
	for _, c := range s.CIDRs {
		got[c] = true
	}
	for w := range want {
		if !got[w] {
			t.Errorf("missing CIDR %s in %v", w, s.CIDRs)
		}
	}
	for _, forbidden := range []string{"0.0.0.0/0", "10.233.1.0/30", "10.8.0.2/32"} {
		if got[forbidden] {
			t.Errorf("forbidden CIDR %s present in %v", forbidden, s.CIDRs)
		}
	}
	// Table 52 must be recorded for tailscale0.
	found52 := false
	for _, iface := range s.Interfaces {
		if iface.Name == "tailscale0" {
			for _, tb := range iface.Tables {
				if tb == 52 {
					found52 = true
				}
			}
		}
	}
	if !found52 {
		t.Fatalf("expected table 52 recorded for tailscale0: %+v", s.Interfaces)
	}
}

func TestWatcherLiveNetlinkIntegration(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("NETBOX_TEST_NETLINK") != "1" {
		t.Skip("set NETBOX_TEST_NETLINK=1 and run as root inside an isolated netns")
	}
	run := func(args ...string) {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("cmd %v: %v (%s)", args, err, string(out))
		}
	}
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "eth0", "type", "dummy")
	run("ip", "addr", "add", "192.168.77.5/24", "dev", "eth0")
	run("ip", "link", "set", "eth0", "up")
	run("ip", "link", "add", "et0", "type", "dummy")
	run("ip", "addr", "add", "10.144.1.1/24", "dev", "et0")
	run("ip", "link", "set", "et0", "up")
	run("ip", "route", "add", "10.144.2.0/24", "dev", "et0")

	var notifyCount atomic.Int32
	w := NewWatcher(DefaultPrefixes(), 500*time.Millisecond, func(_ Snapshot) { notifyCount.Add(1) })
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	go w.Run(ctx)

	time.Sleep(700 * time.Millisecond)
	s := w.Snapshot()
	has := func(c string) bool {
		for _, x := range s.CIDRs {
			if x == c {
				return true
			}
		}
		return false
	}
	if !has("10.144.1.0/24") || !has("10.144.2.0/24") {
		t.Fatalf("expected et0 CIDRs, got %v", s.CIDRs)
	}
	if has("192.168.77.0/24") {
		t.Fatalf("eth0 route leaked into VPN CIDRs: %v", s.CIDRs)
	}

	// Add a new route dynamically and verify netlink event triggers update without manual restart.
	run("ip", "route", "add", "10.144.9.0/24", "dev", "et0")
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		s = w.Snapshot()
		if has("10.144.9.0/24") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !has("10.144.9.0/24") {
		t.Fatalf("dynamic route 10.144.9.0/24 not picked up by netlink watcher: %v", s.CIDRs)
	}
}
