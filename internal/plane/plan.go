package plane

import (
	"fmt"
	"net/netip"
	"netbox/internal/config"
	"netbox/internal/netwatch"
	"netbox/internal/vpn"
	"sort"
	"strings"
)

type Candidate struct {
	Name    string `json:"name"`
	Path    Path   `json:"path"`
	Mark    int    `json:"mark"`
	Healthy bool   `json:"healthy"`
}
type Route struct {
	CIDR  string      `json:"cidr"`
	Paths []Candidate `json:"paths"`
}
type Report struct {
	Routes []Route `json:"routes"`
	Error  string  `json:"error,omitempty"`
}
type History map[string]map[string]bool

func contains(prefixes []string, p netip.Prefix) bool {
	for _, s := range prefixes {
		if n, err := netip.ParsePrefix(s); err == nil && n.Overlaps(p) {
			return true
		}
	}
	return false
}

// Reject split-defaults, reserved space, the veth endpoints and FakeIP.
// The /8 floor deliberately excludes broad Internet advertisements.
func eligible(s config.Settings, c string) bool {
	p, err := netip.ParsePrefix(c)
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p != p.Masked() {
		return false
	}
	if contains([]string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", s.FakeIPRange}, p) {
		return false
	}
	for _, ip := range []string{s.HostAddress, s.LocalAddress} {
		if a, e := netip.ParseAddr(ip); e == nil && p.Contains(a) && p.Bits() >= 24 {
			return false
		}
	}
	return !contains(s.Routing.Exclude, p)
}

func rank(order []string, name string) int {
	for i, n := range order {
		if n == name {
			return i
		}
	}
	return len(order)
}

func plan(s config.Settings, history History, states []vpn.Status, snap netwatch.Snapshot, gateways map[string]string) []Route {
	byCIDR := map[string][]Candidate{}
	for _, st := range states {
		if !st.Desired {
			delete(history, st.Name)
			continue
		}
		known := history[st.Name]
		if known == nil {
			known = map[string]bool{}
			history[st.Name] = known
		}
		// Static networks are protected before first contact. Failure preserves
		// learned networks, never a stale live path.
		hints := append([]string{}, st.CIDRs...)
		if st.Name == "tailscale" {
			hints = append(hints, "100.64.0.0/10")
		}
		for c, order := range s.Routing.Priorities {
			if rank(order, st.Name) < len(order) {
				hints = append(hints, c)
			}
		}
		for _, c := range hints {
			if eligible(s, c) {
				known[c] = true
			}
		}
		for _, iface := range snap.Interfaces {
			if rank(st.Interfaces, iface.Name) == len(st.Interfaces) || iface.Name == "lo" || iface.Name == "nb-tun" || strings.HasPrefix(iface.Name, "eth") {
				continue
			}
			routes := append([]string{}, iface.CIDRs...)
			routes = append(routes, st.CIDRs...)
			if st.Name == "tailscale" {
				routes = append(routes, "100.64.0.0/10")
			}
			seen := map[string]bool{}
			for _, c := range routes {
				if !eligible(s, c) || seen[c] {
					continue
				}
				seen[c] = true
				known[c] = true
				if !iface.Up || st.State != "running" {
					continue
				}
				p := Path{iface.Name, gateways[iface.Name+"/"+c]}
				byCIDR[c] = append(byCIDR[c], Candidate{Name: st.Name, Path: p, Healthy: true})
			}
		}
		for c := range known {
			if eligible(s, c) {
				if _, ok := byCIDR[c]; !ok {
					byCIDR[c] = nil
				}
			}
		}
	}
	var out []Route
	for c, paths := range byCIDR {
		order := s.Routing.Priorities[c]
		sort.SliceStable(paths, func(i, j int) bool {
			a, b := paths[i], paths[j]
			x, y := rank(order, a.Name), rank(order, b.Name)
			if x != y {
				return x < y
			}
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.Path.Device < b.Path.Device
		})
		out = append(out, Route{c, paths})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := netip.MustParsePrefix(out[i].CIDR), netip.MustParsePrefix(out[j].CIDR)
		if a.Bits() != b.Bits() {
			return a.Bits() > b.Bits()
		}
		return a.Addr().Less(b.Addr())
	})
	return out
}

// A resolver can reuse one UDP socket across failover. The previous
// conntrack entry would keep its old SNAT address even after rerouting.
// Scope private UDP DNS to the selected lease before conntrack lookup,
// assigning the same zone to replies. Other UDP flows retain their pins.
func dnsZones(s config.Settings, routes []Route) string {
	var outgoing, incoming strings.Builder
	for _, server := range s.PrivateDNSServers {
		addr, err := netip.ParseAddr(server)
		if err != nil || !addr.Is4() {
			continue
		}
		// Routes are ordered longest prefix first, including blocked routes.
		for _, r := range routes {
			if !netip.MustParsePrefix(r.CIDR).Contains(addr) {
				continue
			}
			for _, p := range r.Paths {
				if !p.Healthy {
					continue
				}
				query := fmt.Sprintf("ip daddr %s udp dport 53 ct zone set %d\n", server, p.Mark)
				outgoing.WriteString(query)
				if !s.InterceptDNS {
					incoming.WriteString("iifname \"eth0\" " + query)
				}
				fmt.Fprintf(&incoming, "iifname %q ip saddr %s udp sport 53 ct zone set %d\n", p.Path.Device, server, p.Mark)
				break
			}
			break
		}
	}
	if outgoing.Len() == 0 {
		return ""
	}
	return fmt.Sprintf(`chain dns_out {
 type filter hook output priority raw; policy accept;
 %s}
chain dns_in {
 type filter hook prerouting priority raw; policy accept;
 %s}
`, outgoing.String(), incoming.String())
}

func innerRules(s config.Settings, routes []Route) string {
	var choose, guard, nat, marks strings.Builder
	// Only local DNS may go to a LAN resolver via eth0. VPN DNS must never
	// follow the ordinary default route, including during manual pauses.
	for _, ip := range s.PrivateDNSServers {
		fmt.Fprintf(&guard, "oifname \"eth0\" ip daddr %s meta l4proto { tcp, udp } th dport 53 drop\n", ip)
	}
	for _, ip := range s.Routing.LocalDNS {
		fmt.Fprintf(&marks, "ip daddr %s meta l4proto { tcp, udp } th dport 53 return\n", ip)
	}
	seen := map[int]bool{}
	for _, r := range routes {
		first := 0
		for _, p := range r.Paths {
			if !seen[p.Mark] {
				fmt.Fprintf(&marks, "meta mark %d return\n", p.Mark)
				fmt.Fprintf(&guard, "meta mark %d oifname != %q drop\n", p.Mark, p.Path.Device)
				// A local socket may have selected the eth0 address before
				// OUTPUT rerouted it. SNAT both local and forwarded flows.
				fmt.Fprintf(&nat, "meta mark %d oifname %q masquerade\n", p.Mark, p.Path.Device)
				seen[p.Mark] = true
			}
			if !p.Healthy {
				continue
			}
			if first == 0 {
				first = p.Mark
			}
			fmt.Fprintf(&choose, "ip daddr %s ct mark %d meta mark set %d return\n", r.CIDR, p.Mark, p.Mark)
		}
		if first == 0 {
			fmt.Fprintf(&choose, "ip daddr %s counter drop\n", r.CIDR)
		} else {
			fmt.Fprintf(&choose, "ip daddr %s meta mark set %d ct mark set %d return\n", r.CIDR, first, first)
		}
	}
	dns := ""
	if s.InterceptDNS {
		dns = "meta l4proto { tcp, udp } th dport 53 return"
	}
	return dnsZones(s, routes) + fmt.Sprintf(`chain select_path {
 ip daddr { %s, %s, 127.0.0.0/8 } return
 %s}
chain incoming {
 type filter hook prerouting priority -155; policy accept;
 meta nfproto != ipv4 return
 iifname != "eth0" return
 meta mark set 0
 %s
 jump select_path
}
chain outgoing {
 type route hook output priority -155; policy accept;
 meta nfproto != ipv4 return
 %s
 jump select_path
}
chain verify {
 type filter hook postrouting priority filter; policy accept;
 meta nfproto != ipv4 return
 iifname "eth0" oifname "eth0" drop
 %s}
chain vpn_nat {
 type nat hook postrouting priority srcnat; policy accept;
 meta nfproto != ipv4 return
 %s}`, s.HostAddress, s.LocalAddress, choose.String(), dns, marks.String(), guard.String(), nat.String())
}
