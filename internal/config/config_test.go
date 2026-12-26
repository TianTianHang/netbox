package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndNormalize(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "netboxd.json")
	err := os.WriteFile(p, []byte(`{
  "host_address": "10.233.1.1",
  "local_address": "10.233.1.2",
  "data_dir": "`+d+`",
  "proxy_port": 17895,
  "transparent_mode": "tun",
  "reverse_forwards": [{"protocol":"tcp","listen_port":2222,"host_port":22}],
  "vpn": {"tailscale": {"enable": true, "auth_key_file": "`+d+`/secrets/tskey"}}
}`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.ProxyPort != 17895 || s.TransparentMode != "tun" || !s.VPN.Tailscale.Enable {
		t.Fatalf("unexpected loaded settings: %+v", s)
	}
	if s.DNSPort != 53 || s.FakeIPRange != "198.18.0.0/15" || len(s.UpstreamDNS) == 0 {
		t.Fatalf("defaults not filled: %+v", s)
	}
	if s.SingBoxConfig != filepath.Join(d, "sing-box", "config.json") {
		t.Fatalf("SingBoxConfig derived path mismatch: %s", s.SingBoxConfig)
	}
	if s.VPN.WireGuard.InterfaceName != "wg0" || s.VPN.EasyTier.DevName != "et0" {
		t.Fatalf("VPN interface defaults mismatch: %+v", s.VPN)
	}
}

func TestRejectInvalidPolicy(t *testing.T) {
	for _, c := range []string{"0.0.0.0/0", "::/0", "0.0.0.0/1", "10.0.0.1/24", "x"} {
		s := DefaultSettings()
		s.Routing.Priorities = map[string][]string{c: {"a"}}
		if err := s.Validate(); err == nil {
			t.Fatal(c)
		}
	}
	s := DefaultSettings()
	s.Routing.Probes = map[string]string{"a": "resolver.example:443"}
	if s.Validate() == nil {
		t.Fatal("probes must be literal IPv4 endpoints")
	}
}

func TestRejectExitAndReservedInterfaces(t *testing.T) {
	s := DefaultSettings()
	s.VPN.Tailscale.ExtraArgs = []string{"--exit-node=100.64.0.5"}
	if s.Validate() == nil {
		t.Fatal("allowed exit node")
	}
	s.VPN.Tailscale.ExtraArgs = nil
	s.VPN.WireGuard.InterfaceName = "eth0"
	if s.Validate() == nil {
		t.Fatal("accepted container uplink as VPN")
	}
}

func TestExtraDomainsRequirePrivateDNS(t *testing.T) {
	s := DefaultSettings()
	s.PrivateDomains, s.PrivateDNSServers = nil, nil
	s.VPN.Extra = map[string]VPNExtraSettings{"zt": {Enable: true, PrivateDomains: []string{".zt.local"}}}
	if s.Validate() == nil {
		t.Fatal("accepted enabled extra VPN domains without a private resolver")
	}
	s.VPN.Extra["zt"] = VPNExtraSettings{PrivateDomains: []string{".zt.local"}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}
