package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// Ordered VPN names are matched per destination prefix. Static declarations
// protect destinations even before a VPN first advertises the route.
type Routing struct {
	GuardPort    int                 `json:"guardPort"`
	GuardUID     int                 `json:"-"`
	Enabled      bool                `json:"enabled"`
	Protected    []string            `json:"protectedCIDRs"`
	Exclude      []string            `json:"excludeCIDRs"`
	Priorities   map[string][]string `json:"priorities"`
	Probes       map[string]string   `json:"probes"`
	LocalDomains []string            `json:"localDomains"`
	LocalDNS     []string            `json:"localDNS"`
}

// Validate all values interpolated into nft input, including settings loaded
// outside NixOS. A malformed network must not silently disable a guard.
func (s Settings) Validate() error {
	for _, name := range []string{s.VPN.WireGuard.InterfaceName, s.VPN.EasyTier.DevName} {
		if name == "lo" || name == "nb-tun" || strings.HasPrefix(name, "eth") || len(name) > 15 || strings.ContainsAny(name, "/ \t\n") {
			return fmt.Errorf("invalid VPN interface %q", name)
		}
	}
	for _, arg := range s.VPN.Tailscale.ExtraArgs {
		if strings.HasPrefix(strings.TrimLeft(arg, "-"), "exit-node") {
			return fmt.Errorf("Exit Node is outside net-box routing scope")
		}
	}
	addresses := []string{s.HostAddress, s.LocalAddress}
	addresses = append(addresses, s.PrivateDNSServers...)
	addresses = append(addresses, s.UpstreamDNS...)
	addresses = append(addresses, s.Routing.LocalDNS...)
	for _, ip := range addresses {
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() || a.IsUnspecified() {
			return fmt.Errorf("expected an IPv4 address, got %q", ip)
		}
	}
	if s.HostAddress == s.LocalAddress {
		return fmt.Errorf("veth addresses must differ")
	}
	if len(s.Routing.LocalDomains) > 0 && len(s.Routing.LocalDNS) == 0 {
		return fmt.Errorf("local domains require local DNS")
	}
	if len(s.PrivateDNSServers) == 0 {
		if len(s.PrivateDomains) > 0 {
			return fmt.Errorf("private domains require private DNS")
		}
		for name, extra := range s.VPN.Extra {
			if extra.Enable && len(extra.PrivateDomains) > 0 {
				return fmt.Errorf("VPN %s private domains require private DNS", name)
			}
		}
	}
	for _, list := range [][]string{s.BypassCIDRs, s.ExtraProxiedCIDRs, s.Routing.Protected, s.Routing.Exclude, {s.FakeIPRange}} {
		for _, c := range list {
			p, err := netip.ParsePrefix(c)
			if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
				return fmt.Errorf("invalid IPv4 network %q", c)
			}
		}
	}
	for c, names := range s.Routing.Priorities {
		p, err := netip.ParsePrefix(c)
		if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p != p.Masked() || len(names) == 0 {
			return fmt.Errorf("invalid VPN network or order %q", c)
		}
		seen := map[string]bool{}
		for _, name := range names {
			if name == "" || seen[name] {
				return fmt.Errorf("bad VPN priority %q for %s", name, c)
			}
			seen[name] = true
		}
	}
	for key, probe := range s.Routing.Probes {
		p, err := netip.ParseAddrPort(probe)
		if err != nil || !p.Addr().Is4() || p.Port() == 0 {
			return fmt.Errorf("invalid IPv4 TCP probe for %s", key)
		}
	}
	return nil
}
