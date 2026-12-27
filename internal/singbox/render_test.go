package singbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netbox/internal/config"
)

func renderMap(t *testing.T, s config.Settings, cidrs []string, groups []PrivateGroup) map[string]any {
	t.Helper()
	s.Normalize()
	b, _, _, err := Render(RenderInput{Settings: s, DirectCIDRs: cidrs, PrivateGroups: groups})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal rendered JSON: %v", err)
	}
	return m
}

func TestRenderTproxyVsTunInbounds(t *testing.T) {
	s := config.DefaultSettings()
	s.TransparentMode = "tproxy"
	m := renderMap(t, s, nil, nil)
	inb := m["inbounds"].([]any)
	if len(inb) != 3 {
		t.Fatalf("tproxy expected 3 inbounds, got %v", inb)
	}
	for _, i := range inb {
		if i.(map[string]any)["type"] == "tun" {
			t.Fatal("tun inbound must not be present in tproxy mode")
		}
	}

	s.TransparentMode = "tun"
	m = renderMap(t, s, nil, nil)
	inb = m["inbounds"].([]any)
	if len(inb) != 4 {
		t.Fatalf("tun expected 4 inbounds, got %v", inb)
	}
	tun := inb[3].(map[string]any)
	if tun["type"] != "tun" || tun["interface_name"] != "nb-tun" || tun["stack"] != "gvisor" ||
		tun["auto_route"] != false || tun["strict_route"] != false {
		t.Fatalf("unexpected tun inbound config: %v", tun)
	}
}

func TestDNSListenerAddresses(t *testing.T) {
	s := config.DefaultSettings()
	s.LocalAddress = "10.233.9.2"
	s.DNSPort = 5353
	for _, mode := range []string{"tproxy", "tun"} {
		s.TransparentMode = mode
		doc := renderMap(t, s, nil, nil)
		want := map[string]string{"dns-in": "127.0.0.1", "dns-host": s.LocalAddress}
		for _, item := range doc["inbounds"].([]any) {
			in := item.(map[string]any)
			if in["type"] != "direct" {
				continue
			}
			tag := in["tag"].(string)
			if addr, ok := want[tag]; !ok || in["listen"] != addr || in["listen_port"] != float64(s.DNSPort) {
				t.Fatalf("%s: unexpected DNS listener %v", mode, in)
			}
			delete(want, tag)
		}
		if len(want) != 0 {
			t.Fatalf("%s: missing DNS listeners %v", mode, want)
		}
	}
}

func TestDNSAndRouteRuleOrderingAndExclusion(t *testing.T) {
	s := config.DefaultSettings()
	s.PrivateDomains = []string{".ts.net"}
	s.PrivateDNSServers = []string{"100.100.100.100"}
	m := renderMap(t, s, []string{
		"100.64.7.7/32",
		"100.64.0.0/10", // should subsume 100.64.7.7/32
		"0.0.0.0/0",     // default must be excluded
		"198.18.5.0/24", // overlaps FakeIP 198.18.0.0/15 -> must be excluded
		"192.168.50.0/24",
		"garbage",
	}, nil)

	dns := m["dns"].(map[string]any)
	rules := dns["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("expected 3 dns rules, got %v", rules)
	}
	r0 := rules[0].(map[string]any)
	if r0["server"] != "private-dns-1-1" {
		t.Fatalf("first dns rule must be private DNS, got %v", r0)
	}
	r1 := rules[1].(map[string]any)
	if r1["server"] != "bootstrap-dns-1" {
		t.Fatalf("second dns rule must be dns-in -> bootstrap, got %v", r1)
	}
	r2 := rules[2].(map[string]any)
	if r2["server"] != "fakeip" || r2["rewrite_ttl"].(float64) != 1 {
		t.Fatalf("third dns rule must be fakeip TTL=1, got %v", r2)
	}

	rt := m["route"].(map[string]any)
	if rt["auto_detect_interface"] != false || rt["final"] != "direct" {
		t.Fatalf("route base settings wrong: %v", rt)
	}
	rr := rt["rules"].([]any)
	for _, rule := range []map[string]any{r0, rr[2].(map[string]any)} {
		roots, ok := rule["domain"].([]any)
		if !ok || len(roots) != 1 || roots[0] != "ts.net" {
			t.Fatalf("missing exact private domain in %v", rule)
		}
	}
	lastCIDR := rr[len(rr)-1].(map[string]any)
	if lastCIDR["outbound"] != "direct" || lastCIDR["action"] != "route" {
		t.Fatalf("last route rule should be CIDR direct, got %v", lastCIDR)
	}
	gotCIDRs := map[string]bool{}
	for _, c := range lastCIDR["ip_cidr"].([]any) {
		gotCIDRs[c.(string)] = true
	}
	if !gotCIDRs["100.64.0.0/10"] || !gotCIDRs["192.168.50.0/24"] {
		t.Fatalf("expected compacted CIDRs, got %v", gotCIDRs)
	}
	if gotCIDRs["100.64.7.7/32"] || gotCIDRs["0.0.0.0/0"] || gotCIDRs["198.18.5.0/24"] {
		t.Fatalf("subsumed or forbidden CIDRs leaked: %v", gotCIDRs)
	}
}

func TestPrivateGroupsClaimDomainsAndDNS(t *testing.T) {
	s := config.DefaultSettings()
	groups := []PrivateGroup{
		{Domains: []string{".ts.net", "tailnet.ts.net"}, Servers: []string{"100.100.100.100"}},
		{Domains: []string{"corp.internal", "sub.corp.internal", "evilcorp.internal"}, Servers: []string{"10.9.9.9"}},
	}
	m := renderMap(t, s, nil, groups)
	dns := m["dns"].(map[string]any)
	rules := dns["rules"].([]any)
	if len(rules) != 4 { // 2 private groups + dns-in + fakeip
		t.Fatalf("expected 4 dns rules, got %v", rules)
	}
	r0 := rules[0].(map[string]any)
	r1 := rules[1].(map[string]any)
	if r1["server"] != "private-dns-2-1" {
		t.Fatalf("expected second group server private-dns-2-1, got %v", r1)
	}
	dom0 := r0["domain_suffix"].([]any)
	if len(dom0) != 1 || dom0[0] != ".ts.net" {
		t.Fatalf("group 0 should compact tailnet.ts.net under .ts.net: %v", dom0)
	}
	// sub.corp.internal is a real subdomain of corp.internal -> compacted under group 1's corp.internal;
	// evilcorp.internal is NOT label-boundary subdomain -> stays in group 1 as its own suffix rule?
	// Since both belong to group 1 (same DNS server), group 1 rule holds corp.internal + evilcorp.internal.
	dom1 := r1["domain_suffix"].([]any)
	if len(dom1) != 2 {
		t.Fatalf("expected corp.internal + evilcorp.internal in group 1: %v", dom1)
	}
}

func TestDomainCoveredByBoundary(t *testing.T) {
	if !domainCoveredBy("node1.ts.net", ".ts.net") || !domainCoveredBy("ts.net", ".ts.net") {
		t.Fatal("expected ts.net subdomains covered by .ts.net")
	}
	if domainCoveredBy("evilts.net", ".ts.net") || domainCoveredBy("evilcorp.internal", "corp.internal") {
		t.Fatal("label boundary violation in domainCoveredBy")
	}
}

func TestUserOutboundsOverlay(t *testing.T) {
	d := t.TempDir()
	s := config.DefaultSettings()
	s.SingBoxDir = d

	// Invalid JSON in outbounds.json must fail render (keeps previous good config).
	if err := os.WriteFile(filepath.Join(d, "outbounds.json"), []byte(`{"outbounds":[{"tag":"proxy","type":"socks"}],"final":"missing-tag"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := Render(RenderInput{Settings: s})
	if err == nil || !strings.Contains(err.Error(), "final outbound") {
		t.Fatalf("expected unknown final tag error, got %v", err)
	}

	// Valid array format keeps final=direct.
	if err := os.WriteFile(filepath.Join(d, "outbounds.json"), []byte(`[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1080}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := renderMap(t, s, nil, nil)
	rt := m["route"].(map[string]any)
	if rt["final"] != "direct" || len(m["outbounds"].([]any)) != 2 {
		t.Fatalf("array overlay mismatch: %v", m)
	}
}
