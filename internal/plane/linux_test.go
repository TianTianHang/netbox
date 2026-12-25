package plane

import (
	"context"
	nl "github.com/vishvananda/netlink"
	"net"
	"netbox/internal/config"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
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
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "ve-net-box")
	run("ip", "route", "add", "10.42.0.0/16", "dev", "ve-net-box")
	dial := func() *net.UDPConn {
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("10.42.0.1"), Port: 9099})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	tx := func(name string) uint64 {
		link, err := nl.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		return link.Attrs().Statistics.TxPackets
	}
	send := func(conn *net.UDPConn, want string) {
		t.Helper()
		a0, b0 := tx("wgtest"), tx("ettest")
		_, err := conn.Write([]byte("x"))
		if err != nil && want != "" {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		a1, b1 := tx("wgtest"), tx("ettest")
		if (a1 > a0) != (want == "wgtest") || (b1 > b0) != (want == "ettest") {
			t.Fatalf("want %q, tx deltas %d/%d", want, a1-a0, b1-b0)
		}
	}
	var backup *net.UDPConn
	for step, ok := range []bool{true, false, true, false} {
		if step == 3 {
			routes[0].Paths[1].Healthy = false
		}
		routes[0].Paths[0].Healthy = ok
		if err := k.commit(ctx, innerRules(s, routes), used); err != nil {
			t.Fatal(err)
		}
		conn := dial()
		defer conn.Close()
		switch step {
		case 0:
			send(conn, "wgtest")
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
