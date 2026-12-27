// Package singbox renders and applies sing-box configuration atomically with hot reload.
package singbox

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"netbox/internal/config"
)

type PrivateGroup struct {
	Domains []string `json:"domains"`
	Servers []string `json:"servers"`
}

type RenderInput struct {
	Settings      config.Settings
	DirectCIDRs   []string
	PrivateGroups []PrivateGroup
}

type Result struct {
	Changed   bool   `json:"changed"`
	Applied   bool   `json:"applied"`
	Reloaded  bool   `json:"reloaded"`
	NeedRetry bool   `json:"need_retry,omitempty"`
	Hash      string `json:"hash"`
}

// UserOverlay is loaded from <SingBoxDir>/outbounds.json if present.
// Supported formats:
//   - [ { ... outbound ... }, ... ]
//   - { "outbounds": [ ... ], "final": "optional-outbound-tag" }
type UserOverlay struct {
	Rules     []map[string]any `json:"route_rules"`
	Outbounds []map[string]any `json:"outbounds"`
	Final     string           `json:"final"`
}

func loadUserOverlay(singBoxDir string) (UserOverlay, error) {
	var out UserOverlay
	p := filepath.Join(singBoxDir, "outbounds.json")
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return out, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(b, &out.Outbounds); err != nil {
			return out, fmt.Errorf("parse %s: %w", p, err)
		}
		return out, nil
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, fmt.Errorf("parse %s: %w", p, err)
	}
	return out, nil
}

func normalizeDomain(d string) string {
	return strings.ToLower(strings.TrimSpace(d))
}

func normalizeDomains(domains []string) []string {
	seen := map[string]struct{}{}
	for _, d := range domains {
		d = normalizeDomain(d)
		if d != "" {
			seen[d] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// domainCoveredBy reports whether domain d equals or is a label-boundary subdomain of suffix s.
func domainCoveredBy(d, s string) bool {
	ds := strings.TrimPrefix(strings.ToLower(d), ".")
	ss := strings.TrimPrefix(strings.ToLower(s), ".")
	if ds == "" || ss == "" {
		return false
	}
	return ds == ss || strings.HasSuffix(ds, "."+ss)
}

// CompactPrivateDomains drops exact duplicates and suffixes already covered by a broader suffix.
func CompactPrivateDomains(domains []string) []string {
	norm := normalizeDomains(domains)
	// Sort by length ascending (broader suffix first) for containment check, then final alpha sort.
	sortedByLen := append([]string(nil), norm...)
	sort.Slice(sortedByLen, func(i, j int) bool {
		if len(sortedByLen[i]) != len(sortedByLen[j]) {
			return len(sortedByLen[i]) < len(sortedByLen[j])
		}
		return sortedByLen[i] < sortedByLen[j]
	})
	var kept []string
	for _, d := range sortedByLen {
		covered := false
		for _, k := range kept {
			if domainCoveredBy(d, k) {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, d)
		}
	}
	sort.Strings(kept)
	return kept
}

func buildPrivateGroups(in RenderInput) []PrivateGroup {
	var raw []PrivateGroup
	if len(in.PrivateGroups) > 0 {
		raw = in.PrivateGroups
	} else {
		raw = append(raw, PrivateGroup{Domains: in.Settings.PrivateDomains, Servers: in.Settings.PrivateDNSServers})
	}
	var groups []PrivateGroup
	claimed := map[string]struct{}{}
	for _, g := range raw {
		servers := append([]string(nil), g.Servers...)
		if len(servers) == 0 {
			servers = append([]string(nil), in.Settings.PrivateDNSServers...)
		}
		if len(servers) == 0 {
			continue
		}
		var doms []string
		for _, d := range normalizeDomains(g.Domains) {
			if _, ok := claimed[d]; !ok {
				// Also skip if already covered by a previously claimed domain suffix (label-boundary aware).
				covered := false
				for c := range claimed {
					if domainCoveredBy(d, c) {
						covered = true
						break
					}
				}
				if !covered {
					claimed[d] = struct{}{}
					doms = append(doms, d)
				}
			}
		}
		if len(doms) > 0 {
			groups = append(groups, PrivateGroup{Domains: doms, Servers: servers})
		}
	}
	return groups
}

// CompactCIDRs validates IPv4 CIDRs, rejects default route (0.0.0.0/0) and any CIDR overlapping
// FakeIP space, removes subnets contained within broader kept CIDRs, and returns sorted output.
func CompactCIDRs(cidrs []string, fakeIPRange string) []string {
	var fakeNet *net.IPNet
	if _, n, err := net.ParseCIDR(fakeIPRange); err == nil {
		fakeNet = n
	}
	type item struct {
		s    string
		n    *net.IPNet
		ones int
	}
	var items []item
	seen := map[string]struct{}{}
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil || ip.To4() == nil || n == nil {
			continue
		}
		ones, bits := n.Mask.Size()
		if bits != 32 || ones < 8 {
			continue
		}
		n.IP = n.IP.Mask(n.Mask)
		if fakeNet != nil && (n.Contains(fakeNet.IP) || fakeNet.Contains(n.IP)) {
			continue // never route FakeIP space through direct CIDR shortcuts
		}
		s := n.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		items = append(items, item{s: s, n: n, ones: ones})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].ones != items[j].ones {
			return items[i].ones < items[j].ones
		}
		return items[i].s < items[j].s
	})
	var kept []item
	for _, it := range items {
		contained := false
		for _, k := range kept {
			if k.n.Contains(it.n.IP) {
				contained = true
				break
			}
		}
		if !contained {
			kept = append(kept, it)
		}
	}
	out := make([]string, 0, len(kept))
	for _, it := range kept {
		out = append(out, it.s)
	}
	sort.Strings(out)
	return out
}

// A leading dot in a sing-box suffix covers subdomains only. Include
// the apex explicitly, as in the offline DNS guard and upstream pinning.
func domainRoots(suffixes []string) []string {
	roots := make([]string, 0, len(suffixes))
	for _, suffix := range suffixes {
		roots = append(roots, strings.TrimPrefix(suffix, "."))
	}
	return roots
}

// Render builds a complete sing-box 1.12+ configuration document from base settings plus
// dynamic CIDR/domain discoveries.
func Render(in RenderInput) ([]byte, []string, []string, error) {
	overlay, err := loadUserOverlay(in.Settings.SingBoxDir)
	if err != nil {
		return nil, nil, nil, err
	}
	return render(in, overlay)
}

// RenderBootstrap is safe for the Nix store. Never read outbounds.json,
// which can contain proxy credentials and is only available at runtime.
func RenderBootstrap(in RenderInput) ([]byte, error) {
	b, _, _, err := render(in, UserOverlay{})
	return b, err
}

func render(in RenderInput, overlay UserOverlay) ([]byte, []string, []string, error) {
	s := in.Settings
	groups := buildPrivateGroups(in)
	if s.Routing.Enabled {
		in.DirectCIDRs = nil
	}
	directCIDRs := CompactCIDRs(in.DirectCIDRs, s.FakeIPRange)

	// Collect all private domains for route direct rule and status reporting.
	var allDomains []string
	for _, g := range groups {
		allDomains = append(allDomains, g.Domains...)
	}
	allDomains = CompactPrivateDomains(allDomains)

	upstream := s.UpstreamDNS
	if len(upstream) == 0 {
		upstream = []string{"223.5.5.5"}
	}
	dnsServers := []map[string]any{}
	for i, ip := range upstream {
		dnsServers = append(dnsServers, map[string]any{
			"tag":    fmt.Sprintf("bootstrap-dns-%d", i+1),
			"type":   "udp",
			"server": ip,
		})
	}
	dnsServers = append(dnsServers, map[string]any{
		"tag":         "fakeip",
		"type":        "fakeip",
		"inet4_range": s.FakeIPRange,
	})
	for gi, g := range groups {
		for sj, srv := range g.Servers {
			dnsServers = append(dnsServers, map[string]any{
				"tag":    fmt.Sprintf("private-dns-%d-%d", gi+1, sj+1),
				"type":   "udp",
				"server": srv,
			})
		}
	}

	// DNS rule order is critical:
	// 1. private domain suffixes -> private DNS (never FakeIP)
	// 2. container-local dns-in queries -> real upstream answers (protects tailscaled/wg daemons from FakeIP)
	// 3. all other A/AAAA queries -> FakeIP (TTL=1 so disable/off expires caches in ~1s)
	// A wildcard UDP listener on :53 prevents TProxy from binding the
	// original resolver address to return transparent DNS replies.
	dnsInbounds := []string{"dns-in", "dns-host"}
	dnsRules := []map[string]any{}
	for gi, g := range groups {
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": g.Domains,
			"domain":        domainRoots(g.Domains),
			"server":        fmt.Sprintf("private-dns-%d-1", gi+1),
		})
	}
	dnsRules = append(dnsRules,
		map[string]any{"inbound": dnsInbounds, "server": "bootstrap-dns-1"},
		map[string]any{"query_type": []string{"A", "AAAA"}, "server": "fakeip", "rewrite_ttl": 1},
	)

	inbounds := []map[string]any{
		{
			"type":        "tproxy",
			"tag":         "tproxy-in",
			"listen":      "0.0.0.0",
			"listen_port": s.ProxyPort,
		},
		{
			"type":        "direct",
			"tag":         "dns-in",
			"listen":      "127.0.0.1",
			"listen_port": s.DNSPort,
		},
		{
			"type":        "direct",
			"tag":         "dns-host",
			"listen":      s.LocalAddress,
			"listen_port": s.DNSPort,
		},
	}
	if s.TransparentMode == "tun" {
		// sing-tun v0.7.13's mixed/system TCP NAT keys only on the source
		// endpoint. gVisor keeps flows to different destinations distinct.
		inbounds = append(inbounds, map[string]any{
			"type":           "tun",
			"tag":            "tun-in",
			"stack":          "gvisor",
			"interface_name": "nb-tun",
			"address":        []string{s.TunAddress},
			"mtu":            1500,
			"auto_route":     false,
			"strict_route":   false,
		})
	}

	outbounds := []map[string]any{{"type": "direct", "tag": "direct"}}
	tags := map[string]struct{}{"direct": {}}
	for _, ob := range overlay.Outbounds {
		tag, _ := ob["tag"].(string)
		if tag == "" {
			return nil, nil, nil, fmt.Errorf("outbounds.json: outbound entry missing non-empty tag")
		}
		if tag == "direct" {
			return nil, nil, nil, fmt.Errorf("outbounds.json: tag 'direct' is reserved by netboxd")
		}
		if _, dup := tags[tag]; dup {
			return nil, nil, nil, fmt.Errorf("outbounds.json: duplicate outbound tag %q", tag)
		}
		// The default outbound resolver is public. Pin private upstream
		// hostnames to their DNS group even when resolving a proxy endpoint.
		if server, ok := ob["server"].(string); ok && net.ParseIP(server) == nil {
			resolved := false
			for i, g := range groups {
				for _, suffix := range g.Domains {
					if domainCoveredBy(strings.TrimSuffix(server, "."), suffix) {
						ob["domain_resolver"] = fmt.Sprintf("private-dns-%d-1", i+1)
						resolved = true
						break
					}
				}
				if resolved {
					break
				}
			}
		}
		tags[tag] = struct{}{}
		outbounds = append(outbounds, ob)
	}

	final := "direct"
	if overlay.Final != "" {
		if _, ok := tags[overlay.Final]; !ok {
			return nil, nil, nil, fmt.Errorf("outbounds.json: final outbound %q not found in outbounds", overlay.Final)
		}
		final = overlay.Final
	}

	routeRules := []map[string]any{
		{"inbound": dnsInbounds, "action": "hijack-dns"},
		{"port": 53, "action": "hijack-dns"},
	}
	if len(allDomains) > 0 {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": allDomains,
			"domain":        domainRoots(allDomains),
			"action":        "route",
			"outbound":      "direct",
		})
	}
	if len(directCIDRs) > 0 {
		routeRules = append(routeRules, map[string]any{
			"ip_cidr":  directCIDRs,
			"action":   "route",
			"outbound": "direct",
		})
	}

	routeRules = append(routeRules, overlay.Rules...)
	doc := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers":           dnsServers,
			"rules":             dnsRules,
			"independent_cache": true,
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "bootstrap-dns-1",
			"rules":                   routeRules,
			"final":                   final,
			"auto_detect_interface":   false,
		},
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, nil, nil, err
	}
	b = append(b, '\n')
	return b, directCIDRs, allDomains, nil
}
