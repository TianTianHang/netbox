package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"netbox/internal/config"
	"netbox/internal/singbox"
	"netbox/internal/vpn"
)

func TestVersionNonEmpty(t *testing.T) {
	if version == "" {
		t.Fatal("version must not be empty")
	}
}

func TestBootstrapDNS(t *testing.T) {
	for _, mode := range []string{"tproxy", "tun"} {
		t.Run(mode, func(t *testing.T) {
			s := config.DefaultSettings()
			s.TransparentMode = mode
			s.SingBoxDir = t.TempDir()
			s.Routing.Enabled = true
			s.Routing.LocalDomains = []string{".lan"}
			s.Routing.LocalDNS = []string{"192.168.1.1"}
			s.VPN.Extra = map[string]config.VPNExtraSettings{
				"zt":  {Enable: true, PrivateDomains: []string{".zt.local"}},
				"off": {PrivateDomains: []string{".disabled"}},
			}
			input := renderInput(s, nil, vpn.NewManager(s).Contributions(context.Background()))
			boot, err := singbox.RenderBootstrap(input)
			if err != nil {
				t.Fatal(err)
			}
			live, _, _, err := singbox.Render(input)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(boot, live) {
				t.Fatal("bootstrap and runtime differ without dynamic inputs")
			}

			var cfg struct {
				DNS struct {
					Servers []struct{ Tag, Server string }
					Rules   []struct {
						Domain, Inbound []string
						Suffix          []string `json:"domain_suffix"`
						Server          string
					}
				}
			}
			if err := json.Unmarshal(boot, &cfg); err != nil {
				t.Fatal(err)
			}
			ips := map[string]string{}
			for _, srv := range cfg.DNS.Servers {
				ips[srv.Tag] = srv.Server
			}
			rules := cfg.DNS.Rules
			if len(rules) != 5 || !slices.Equal(rules[3].Inbound, []string{"dns-in", "dns-host"}) || rules[4].Server != "fakeip" {
				t.Fatalf("unexpected DNS rule order: %+v", rules)
			}
			for i, want := range []struct{ root, ip string }{
				{"lan", "192.168.1.1"}, {"ts.net", "100.100.100.100"}, {"zt.local", "100.100.100.100"},
			} {
				r := rules[i]
				if !slices.Equal(r.Domain, []string{want.root}) || !slices.Equal(r.Suffix, []string{"." + want.root}) || ips[r.Server] != want.ip {
					t.Errorf("DNS rule %d: %+v resolves via %q, want %+v", i, r, ips[r.Server], want)
				}
			}
			overlay := []byte(`[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1080,"password":"runtime-only"}]`)
			if err := os.WriteFile(filepath.Join(s.SingBoxDir, "outbounds.json"), overlay, 0600); err != nil {
				t.Fatal(err)
			}
			if b, err := singbox.RenderBootstrap(input); err != nil || !bytes.Equal(b, boot) {
				t.Fatalf("runtime overlay affected bootstrap: %v", err)
			}
			if b, _, _, err := singbox.Render(input); err != nil || !bytes.Contains(b, []byte("runtime-only")) {
				t.Fatalf("runtime overlay not applied: %v", err)
			}
		})
	}
}
