package plane

import (
	"context"
	"net"
	"netbox/internal/config"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Run only in a disposable Linux VM/netns. Requires nft, iproute2 and NET_ADMIN.
func TestLinuxPolicy(t *testing.T) {
	if os.Getenv("NETBOX_TEST_NETLINK") != "1" {
		t.Skip("requires isolated network namespace")
	}
	run := func(name string, argv ...string) string {
		t.Helper()
		out, err := exec.Command(name, argv...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v %s", name, argv, err, out)
		}
		return string(out)
	}
	ctx := context.Background()
	d := t.TempDir()
	s := config.DefaultSettings()
	for _, dev := range []string{"wgtest", "ettest", "ve-net-box"} {
		run("ip", "link", "add", dev, "type", "dummy")
		defer exec.Command("ip", "link", "del", dev).Run()
		run("ip", "link", "set", dev, "up")
	}
	run("ip", "rule", "add", "priority", "1000", "fwmark", "1000", "table", "1000")
	defer exec.Command("ip", "rule", "del", "priority", "1000", "fwmark", "1000", "table", "1000").Run()
	open := func() *Kernel {
		k, err := openKernel(d, "nft", "netbox_test")
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	k := open()
	defer func() {
		if err := open().commit(ctx, "", nil); err != nil {
			t.Error(err)
		}
	}()
	a, b := Path{Device: "wgtest"}, Path{Device: "ettest"}
	first, err := k.ensure("a", a)
	if err != nil || first <= 1000 {
		t.Fatal(first, err)
	}
	second, err := k.ensure("b", b)
	if err != nil || first == second {
		t.Fatal(second, err)
	}
	used := map[string]bool{"a": true, "b": true}
	routes := []Route{{"10.42.0.0/16", []Candidate{{"a", a, first, true}, {"b", b, second, true}}}, {"10.43.0.0/16", nil}}
	run("ip", "addr", "add", "10.98.1.2/24", "dev", "wgtest")
	run("ip", "addr", "add", "10.98.2.2/24", "dev", "ettest")
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "ve-net-box")
	run("ip", "route", "add", "10.42.0.0/16", "dev", "ve-net-box")
	// Simulate a peer enforcing per-tunnel AllowedIPs. Sending with
	// the address chosen by the main route must fail this check.
	run("nft", "add", "table", "inet", "nb_peer")
	defer exec.Command("nft", "delete", "table", "inet", "nb_peer").Run()
	run("nft", "add chain inet nb_peer source { type filter hook postrouting priority 110; policy accept; }")
	run("nft", `add rule inet nb_peer source oifname "wgtest" ip saddr != 10.98.1.2 drop`)
	run("nft", `add rule inet nb_peer source oifname "ettest" ip saddr != 10.98.2.2 drop`)
	s.PrivateDNSServers = []string{"10.42.0.1"}
	dial := func(port int) *net.UDPConn {
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("10.42.0.1"), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	// Count only our IPv4 test packets, not unrelated interface traffic
	// such as IPv6 router solicitations or address configuration.
	for _, dev := range []string{"wgtest", "ettest"} {
		run("nft", `add rule inet nb_peer source ip daddr 10.42.0.1 meta l4proto udp oifname "`+dev+`" counter`)
	}
	counts := regexp.MustCompile(`oifname "(wgtest|ettest)" counter packets ([0-9]+)`)
	wantCounts := map[string]int{"wgtest": 0, "ettest": 0}
	send := func(conn *net.UDPConn, want string) {
		t.Helper()
		_, err := conn.Write([]byte("x"))
		if want != "" {
			if err != nil {
				t.Fatal(err)
			}
			wantCounts[want]++
		}
		out := run("nft", "-n", "list", "chain", "inet", "nb_peer", "source")
		hits := counts.FindAllStringSubmatch(out, -1)
		if len(hits) != 2 {
			t.Fatalf("missing test counters: %s", out)
		}
		for _, hit := range hits {
			if hit[2] != strconv.Itoa(wantCounts[hit[1]]) {
				t.Fatalf("want %v, got %s", wantCounts, out)
			}
		}
	}
	// sing-box reuses a connected UDP socket even when the path changes.
	resolver := dial(53)
	defer resolver.Close()
	var backup *net.UDPConn
	for step, ok := range []bool{true, false, true, false} {
		if step == 3 {
			routes[0].Paths[1].Healthy = false
		}
		routes[0].Paths[0].Healthy = ok
		if err := k.commit(ctx, innerRules(s, routes), used); err != nil {
			t.Fatal(err)
		}
		send(resolver, []string{"wgtest", "ettest", "wgtest", ""}[step])
		conn := dial(9099)
		defer conn.Close()
		switch step {
		case 0:
			send(conn, "wgtest")
			before := run("nft", "-a", "list", "table", "inet", "netbox_test")
			run("nft", "flush", "chain", "inet", "netbox_test", "vpn_nat")
			if err := open().commit(ctx, innerRules(s, routes), used); err != nil {
				t.Fatal(err)
			}
			after := run("nft", "-a", "list", "table", "inet", "netbox_test")
			if !strings.Contains(after, "masquerade") || before == after {
				t.Fatal("flushed chain not rebuilt", after)
			}
			if err := open().commit(ctx, innerRules(s, routes), used); err != nil {
				t.Fatal(err)
			}
			if got := run("nft", "-a", "list", "table", "inet", "netbox_test"); got != after {
				t.Fatal("unnecessary table replacement")
			}
		case 1:
			backup = conn
			send(conn, "ettest")
		case 2:
			send(backup, "ettest")
			send(conn, "wgtest")
		case 3:
			send(conn, "")
		}
		k = open()
		if id, err := k.ensure("a", a); err != nil || id != first {
			t.Fatal("lease drift", id, first, err)
		}
	}
	if !strings.Contains(run("ip", "route", "get", "10.42.0.1", "mark", strconv.Itoa(first)), "wgtest") {
		t.Fatal("bad mark routing")
	}
	run("ip", "addr", "add", "10.233.1.1/30", "dev", "ve-net-box")
	id, err := k.ensure("host", Path{"ve-net-box", s.LocalAddress})
	if err != nil {
		t.Fatal(err)
	}
	s.Routing.GuardUID = 992
	s.Routing.GuardPort = 19553
	for _, mode := range [][2]bool{{true, true}, {false, true}, {false, false}} {
		if err := k.commit(ctx, hostRules(s, nil, []string{"10.42.0.0/16"}, id, mode[0], mode[1]), map[string]bool{"host": true}); err != nil {
			t.Fatal(err)
		}
		k = open()
	}
	if err := k.commit(ctx, "", nil); err != nil {
		t.Fatal(err)
	}
	rules := run("ip", "rule")
	if !strings.Contains(rules, "1000:") || strings.Contains(rules, strconv.Itoa(first)+":") || strings.Contains(rules, strconv.Itoa(id)+":") {
		t.Fatal(rules)
	}
}
