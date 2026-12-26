package plane

import (
	"netbox/internal/config"
	"netbox/internal/netwatch"
	"netbox/internal/vpn"
	"strings"
	"testing"
)

func TestFailoverAndRecovery(t *testing.T) {
	s := config.DefaultSettings()
	const c = "10.80.0.0/16"
	s.Routing.Priorities = map[string][]string{c: {"wireguard", "easytier"}}
	s.Routing.Exclude = []string{"10.90.0.0/16"}
	hist := History{}
	states := []vpn.Status{{Name: "wireguard", Desired: true, State: "running", Interfaces: []string{"wg0"}}, {Name: "easytier", Desired: true, State: "running", Interfaces: []string{"et0"}}}
	snap := netwatch.Snapshot{Interfaces: []netwatch.InterfaceInfo{
		{Name: "wg0", Up: true, CIDRs: []string{c, "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "10.90.0.0/16", "::/0", "198.18.0.0/15"}},
		{Name: "et0", Up: true, CIDRs: []string{c}},
	}}
	check := func(active string, n int) {
		t.Helper()
		got := plan(s, hist, states, snap, nil)
		if len(got) != 1 || got[0].CIDR != c || len(got[0].Paths) != n || n > 0 && got[0].Paths[0].Name != active {
			t.Fatal(got)
		}
	}
	check("wireguard", 2)
	snap.Interfaces[0].Up = false
	check("easytier", 1)
	snap.Interfaces[0].Up = true
	check("wireguard", 2)
	routes := plan(s, hist, states, snap, nil)
	routes[0].Paths[0].Mark = 1001
	routes[0].Paths[1].Mark = 1002
	rules := innerRules(s, routes)
	pin := strings.Index(rules, "ct mark 1002 meta mark set 1002")
	choose := strings.Index(rules, "meta mark set 1001 ct mark set 1001")
	if pin < 0 || choose <= pin {
		t.Fatal(rules)
	}
	routes[0].Paths[0].Healthy = false
	if rules := innerRules(s, routes); !strings.Contains(rules, "ct mark set 1002") || strings.Contains(rules, "ct mark 1001 ") {
		t.Fatal(rules)
	}
	snap.Interfaces = nil
	s.Routing.Priorities = nil
	check("", 0)
	if rules := innerRules(s, plan(s, hist, states, snap, nil)); !strings.Contains(rules, c+" counter drop") {
		t.Fatal(rules)
	}
	states[0].Desired = false
	check("", 0)
	states[1].Desired = false
	if got := plan(s, hist, states, snap, nil); len(got) > 0 {
		t.Fatal(got)
	}
}
func TestSelectiveHostProtection(t *testing.T) {
	s := config.DefaultSettings()
	s.Routing.Protected = []string{"203.0.113.0/24"}
	local := []string{"10.22.0.0/24"}
	learned := []string{"10.22.0.0/16"}
	overlaps := localOverlaps([]string{"192.168.1.0/24", local[0], local[0]}, learned, s.Routing.Protected)
	if len(overlaps) != 1 || overlaps[0] != local[0] {
		t.Fatal(overlaps)
	}
	down := hostRules(s, overlaps, learned, 0, false, false)
	i, j := strings.Index(down, "10.22.0.0/24 return"), strings.Index(down, "10.22.0.0/16 counter drop")
	if i < 0 || j <= i || !strings.Contains(down, "203.0.113.0/24 counter drop") || strings.Contains(down, "meta mark set 1000") {
		t.Fatal(down)
	}
	off := hostRules(s, overlaps, learned, 1000, false, true)
	if !strings.Contains(off, "10.22.0.0/16 counter meta mark set 1000") || !strings.Contains(off, "dnat ip to") || !strings.Contains(off, "203.0.113.0/24 counter drop") {
		t.Fatal(off)
	}
}

func TestLocalAndForwardedVPNSourceNAT(t *testing.T) {
	s := config.DefaultSettings()
	s.PrivateDNSServers = []string{"10.80.0.53"}
	rules := innerRules(s, []Route{{"10.80.0.0/16", []Candidate{
		{"main", Path{Device: "wg0"}, 1003, true},
		{"backup", Path{Device: "wgsec0"}, 1012, true},
	}}})
	lines := map[string]bool{}
	for _, rule := range strings.Split(rules, "\n") {
		lines[strings.TrimSpace(rule)] = true
	}
	for _, line := range []string{
		`meta mark 1003 oifname "wg0" masquerade`,
		`meta mark 1012 oifname "wgsec0" masquerade`,
		`meta mark 1003 oifname != "wg0" drop`,
		`oifname "eth0" ip daddr 10.80.0.53 meta l4proto { tcp, udp } th dport 53 drop`,
	} {
		if !lines[line] {
			t.Fatalf("missing %s in %s", line, rules)
		}
	}
}

func TestPrivateDNSZoneFollowsMostSpecificHealthyPath(t *testing.T) {
	s := config.DefaultSettings()
	s.PrivateDNSServers = []string{"10.80.0.53"}
	a := Candidate{"a", Path{Device: "wg0"}, 1003, true}
	b := Candidate{"b", Path{Device: "wgsec0"}, 1012, true}
	routes := []Route{{"10.80.0.0/24", []Candidate{a, b}}, {"10.80.0.0/16", []Candidate{a}}}
	routes[0].Paths[0].Healthy = false
	for _, intercept := range []bool{true, false} {
		s.InterceptDNS = intercept
		rules := dnsZones(s, routes)
		if !strings.Contains(rules, "ip daddr 10.80.0.53 udp dport 53 ct zone set 1012") ||
			!strings.Contains(rules, "iifname \"wgsec0\" ip saddr 10.80.0.53 udp sport 53 ct zone set 1012") ||
			strings.Contains(rules, "1003") || strings.Contains(rules, "eth0") == intercept {
			t.Fatal(rules)
		}
	}
	routes[0].Paths[1].Healthy = false
	if got := dnsZones(s, routes); got != "" {
		t.Fatalf("blocked prefix fell through: %s", got)
	}
}

func TestMissingDNSGuardUserBlocksInsteadOfRedirecting(t *testing.T) {
	s := config.DefaultSettings()
	s.Routing.GuardPort = 19553
	rules := hostRules(s, nil, nil, 0, false, false)
	if strings.Contains(rules, "redirect to") || !strings.Contains(rules, "th dport 53 counter drop") {
		t.Fatal(rules)
	}
}
