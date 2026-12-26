package plane

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"netbox/internal/config"
)

// PreviewHost renders the policy for an offline nft syntax/installation check.
func PreviewHost(s config.Settings) string {
	return "table inet netbox {\n" + hostRules(s, nil, []string{"10.42.0.0/16"}, 1000, true, true) + "\n}\n"
}

func localOverlaps(local, learned, protected []string) []string {
	var overlaps []string
	for _, l := range local {
		p := netip.MustParsePrefix(l)
		if contains(learned, p) || contains(protected, p) {
			overlaps = append(overlaps, l)
		}
	}
	sort.Strings(overlaps)
	return slices.Compact(overlaps)
}

func hostRules(s config.Settings, overlaps, learned []string, id int, proxy, dns bool) string {
	var out, nat strings.Builder
	fmt.Fprintf(&out, `chain dispatch {
 type route hook output priority mangle; policy accept;
 meta nfproto != ipv4 return
 oifname { "lo", "ve-net-box" } return
 ip daddr { %s, %s, 255.255.255.255 } return
`, s.HostAddress, s.LocalAddress)
	send := "counter drop"
	if id != 0 {
		send = fmt.Sprintf("counter meta mark set %d accept", id)
	}
	match := func(cidrs []string, action string) {
		for _, c := range cidrs {
			fmt.Fprintf(&out, " ip daddr %s %s\n", c, action)
		}
	}
	if s.InterceptDNS {
		if proxy {
			fmt.Fprintf(&out, " meta l4proto { tcp, udp } th dport 53 %s\n", send)
		} else if dns {
			fmt.Fprintf(&nat, `chain real_dns {
 type nat hook output priority dstnat; policy accept;
 meta nfproto ipv4 oifname != "lo" ip daddr != %s meta l4proto { tcp, udp } th dport 53 dnat ip to %s:%d
}
`, s.LocalAddress, s.LocalAddress, s.DNSPort)
			out.WriteString(" meta l4proto { tcp, udp } th dport 53 return\n")
		} else if len(s.PrivateDomains) > 0 || len(s.Routing.LocalDomains) > 0 {
			if s.Routing.GuardUID > 0 && s.Routing.GuardPort > 0 {
				fmt.Fprintf(&nat, `chain guard_dns {
 type nat hook output priority dstnat; policy accept;
 meta nfproto ipv4 oifname != "lo" meta skuid != %d meta l4proto { tcp, udp } th dport 53 redirect to :%d
}
`, s.Routing.GuardUID, s.Routing.GuardPort)
			} else {
				out.WriteString(" meta l4proto { tcp, udp } th dport 53 counter drop\n")
			}
		}
	}
	// Connected LANs win over overlapping VPNs. Never exempt an entire
	// VPN prefix merely because it contains a smaller local LAN.
	match(overlaps, "return")
	match(learned, send)
	if proxy {
		match(s.Routing.Protected, send)
		match(s.ExtraProxiedCIDRs, send)
		match(s.BypassCIDRs, "return")
		match([]string{s.FakeIPRange}, send)
		fmt.Fprintf(&out, " meta l4proto { tcp, udp } %s\n", send)
	} else {
		match(s.Routing.Protected, "counter drop")
		match([]string{s.FakeIPRange}, "counter drop")
	}
	out.WriteString("}\n")
	if id != 0 {
		fmt.Fprintf(&out, `chain verify {
 type filter hook postrouting priority filter; policy accept;
 meta nfproto ipv4 meta mark %d oifname != "ve-net-box" drop
}
`, id)
	}
	out.WriteString(`chain clear {
 type filter hook prerouting priority mangle; policy accept;
 meta nfproto ipv4 iifname "ve-net-box" meta mark set 0
}
chain egress {
 type nat hook postrouting priority srcnat; policy accept;
 meta nfproto ipv4 iifname "ve-net-box" oifname != "ve-net-box" oifname != "lo" masquerade
}
`)
	return out.String() + nat.String()
}

func fetch(ctx context.Context, s config.Settings) ([]string, error) {
	url := fmt.Sprintf("http://%s:%d/api/v1/plane", s.LocalAddress, s.ManagementPort)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("plane status %d", resp.StatusCode)
	}
	var report Report
	if err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&report); err != nil {
		return nil, err
	}
	if report.Error != "" {
		return nil, fmt.Errorf("container L3: %s", report.Error)
	}
	var learned []string
	for _, r := range report.Routes {
		if !eligible(s, r.CIDR) {
			return nil, fmt.Errorf("invalid learned prefix %q", r.CIDR)
		}
		learned = append(learned, r.CIDR)
	}
	return learned, nil
}

func Host(ctx context.Context, s config.Settings, dir string, proxy, ready, clear bool) error {
	k, err := openKernel(dir, s.NftBin, "netbox")
	if err != nil {
		return err
	}
	if clear {
		return k.commit(ctx, "", nil)
	}
	var learned, local []string
	cache := filepath.Join(dir, "protected.json")
	if err = load(cache, &learned); err != nil {
		return err
	}
	for _, v := range learned {
		if p, e := netip.ParsePrefix(v); e != nil || !p.Addr().Is4() || p.Bits() < 8 {
			return fmt.Errorf("invalid cached prefix %q", v)
		}
	}
	link, err := net.InterfaceByName("ve-net-box")
	if link == nil {
		err = nil
	}
	live := link != nil && err == nil && link.Flags&net.FlagUp != 0
	if live {
		next, e := fetch(ctx, s)
		if e != nil {
			log.Printf("retaining protected prefixes: %v", e)
			live = false
		} else {
			if err = save(cache, next); err != nil {
				return err
			}
			learned = next
		}
	}
	for _, r := range k.routes {
		if r.Table == 254 && r.Scope == 253 && r.Dst != nil && r.Dst.String() != "0.0.0.0/0" && (link == nil || link.Index != r.LinkIndex) {
			local = append(local, r.Dst.String())
		}
	}
	// Each host tick runs in a fresh process. Persist the last warning
	// set alongside the committed leases, including a return to no overlap.
	overlaps := localOverlaps(local, learned, s.Routing.Protected)
	if !slices.Equal(overlaps, k.LocalOverlaps) {
		if len(overlaps) > 0 {
			log.Printf("local networks %v overlap VPN/protected space; keeping local routes", overlaps)
		}
		k.LocalOverlaps = overlaps
	}
	id := 0
	used := map[string]bool{}
	if live {
		id, err = k.ensure("host", Path{"ve-net-box", s.LocalAddress})
		if err != nil {
			log.Printf("host path unavailable: %v", err)
			live = false
		} else {
			used["host"] = true
		}
	}
	rules := hostRules(s, overlaps, learned, id, proxy && ready && live, ready && live)
	if e := k.commit(ctx, rules, used); e != nil {
		return e
	}
	if proxy && (!ready || !live) {
		return fmt.Errorf("proxy unavailable, fallback rules installed")
	}
	return err
}
