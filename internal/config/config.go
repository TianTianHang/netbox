// Package config defines netboxd's non-secret runtime settings and secret file references.
// Secrets themselves (auth keys, WireGuard private keys, EasyTier network secrets) are only
// read at runtime from files or passed via environment variables, never stored in /nix/store.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type ForwardSpec struct {
	Protocol   string `json:"protocol"` // "tcp" or "udp"
	ListenPort int    `json:"listen_port"`
	HostPort   int    `json:"host_port"`
}

type VPNExtraSettings struct {
	Managed           bool     `json:"managed"`
	Enable            bool     `json:"enable"`
	InterfacePrefixes []string `json:"interface_prefixes"`
	StaticCIDRs       []string `json:"static_cidrs"`
	PrivateDomains    []string `json:"private_domains"`
}

type TailscaleSettings struct {
	Enable       bool     `json:"enable"`
	LoginServer  string   `json:"login_server"`
	AuthKeyFile  string   `json:"auth_key_file"`
	AcceptRoutes bool     `json:"accept_routes"`
	ExtraArgs    []string `json:"extra_args"`
}

type WireGuardSettings struct {
	Enable        bool   `json:"enable"`
	ConfigFile    string `json:"config_file"`
	UseUserspace  bool   `json:"use_userspace"`
	InterfaceName string `json:"interface_name"`
}

type EasyTierSettings struct {
	Enable            bool     `json:"enable"`
	Servers           []string `json:"servers"`
	NetworkName       string   `json:"network_name"`
	NetworkSecretFile string   `json:"network_secret_file"`
	IPv4              string   `json:"ipv4"`
	DevName           string   `json:"dev_name"`
	ExtraArgs         []string `json:"extra_args"`
}

type VPNSettings struct {
	Tailscale TailscaleSettings           `json:"tailscale"`
	WireGuard WireGuardSettings           `json:"wireguard"`
	EasyTier  EasyTierSettings            `json:"easytier"`
	Extra     map[string]VPNExtraSettings `json:"extra"`
}

type RemoteManagement struct {
	Enable       bool     `json:"enable"`
	Port         int      `json:"port"`
	PasswordFile string   `json:"passwordFile"`
	CertFile     string   `json:"certFile"`
	KeyFile      string   `json:"keyFile"`
	Allowed      []string `json:"allowed"`
}

type Settings struct {
	Routing         Routing          `json:"routing"`
	Remote          RemoteManagement `json:"remote"`
	HostAddress     string           `json:"host_address"`
	LocalAddress    string           `json:"local_address"`
	DataDir         string           `json:"data_dir"`
	ManagementPort  int              `json:"management_port"`
	ProxyPort       int              `json:"proxy_port"`
	DNSPort         int              `json:"dns_port"`
	FakeIPRange     string           `json:"fakeip_range"`
	TransparentMode string           `json:"transparent_mode"`
	TunAddress      string           `json:"tun_address"`

	InterceptDNS      bool     `json:"intercept_dns"`
	BypassCIDRs       []string `json:"bypass_cidrs"`
	ExtraProxiedCIDRs []string `json:"extra_proxied_cidrs"`
	PrivateDomains    []string `json:"private_domains"`
	PrivateDNSServers []string `json:"private_dns_servers"`
	UpstreamDNS       []string `json:"upstream_dns"`

	ReverseForwards []ForwardSpec `json:"reverse_forwards"`
	VPN             VPNSettings   `json:"vpn"`

	// Container runtime paths (populated by container.nix; have sane standalone defaults).
	RunDir         string `json:"run_dir"`
	SingBoxBin     string `json:"sing_box_bin"`
	SingBoxDir     string `json:"sing_box_dir"`
	SingBoxConfig  string `json:"sing_box_config"`
	TailscaledBin  string `json:"tailscaled_bin"`
	TailscaleBin   string `json:"tailscale_bin"`
	WGBin          string `json:"wg_bin"`
	WireGuardGoBin string `json:"wireguard_go_bin"`
	EasyTierBin    string `json:"easytier_bin"`
	IPBin          string `json:"ip_bin"`
	NftBin         string `json:"nft_bin"`
	SystemctlBin   string `json:"systemctl_bin"`

	WatchPrefixes   []string `json:"watch_prefixes"`
	PollIntervalSec int      `json:"poll_interval_sec"`
	DebounceMS      int      `json:"debounce_ms"`
}

func DefaultSettings() Settings {
	return Settings{
		HostAddress:     "10.233.1.1",
		LocalAddress:    "10.233.1.2",
		DataDir:         "/var/lib/net-box",
		ManagementPort:  9090,
		ProxyPort:       7895,
		DNSPort:         53,
		FakeIPRange:     "198.18.0.0/15",
		TransparentMode: "tproxy",
		TunAddress:      "172.31.255.1/30",
		InterceptDNS:    true,
		UpstreamDNS:     []string{"223.5.5.5", "1.1.1.1"},
		PrivateDomains:  []string{".ts.net"},
		PrivateDNSServers: []string{
			"100.100.100.100",
		},
		RunDir:          "/run/net-box",
		SingBoxBin:      "sing-box",
		TailscaledBin:   "tailscaled",
		TailscaleBin:    "tailscale",
		WGBin:           "wg",
		WireGuardGoBin:  "wireguard-go",
		EasyTierBin:     "easytier-core",
		IPBin:           "ip",
		NftBin:          "nft",
		SystemctlBin:    "systemctl",
		PollIntervalSec: 5,
		DebounceMS:      600,
	}
}

func Load(path string) (Settings, error) {
	s := DefaultSettings()
	b, err := os.ReadFile(path)
	if err != nil {
		return s, fmt.Errorf("read settings %s: %w", path, err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("parse settings %s: %w", path, err)
	}
	s.Normalize()
	return s, s.Validate()
}

func (s *Settings) Normalize() {
	d := DefaultSettings()
	if s.DataDir == "" {
		s.DataDir = d.DataDir
	}
	if s.HostAddress == "" {
		s.HostAddress = d.HostAddress
	}
	if s.LocalAddress == "" {
		s.LocalAddress = d.LocalAddress
	}
	if s.ProxyPort <= 0 || s.ProxyPort > 65535 {
		s.ProxyPort = d.ProxyPort
	}
	if s.DNSPort <= 0 || s.DNSPort > 65535 {
		s.DNSPort = d.DNSPort
	}
	if s.ManagementPort <= 0 || s.ManagementPort > 65535 {
		s.ManagementPort = d.ManagementPort
	}
	if s.FakeIPRange == "" {
		s.FakeIPRange = d.FakeIPRange
	}
	if s.TransparentMode != "tun" {
		s.TransparentMode = "tproxy"
	}
	if s.TunAddress == "" {
		s.TunAddress = d.TunAddress
	}
	if len(s.UpstreamDNS) == 0 {
		s.UpstreamDNS = append([]string(nil), d.UpstreamDNS...)
	}
	if s.RunDir == "" {
		s.RunDir = d.RunDir
	}
	if s.SingBoxDir == "" {
		s.SingBoxDir = filepath.Join(s.DataDir, "sing-box")
	}
	if s.SingBoxConfig == "" {
		s.SingBoxConfig = filepath.Join(s.SingBoxDir, "config.json")
	}
	if s.SingBoxBin == "" {
		s.SingBoxBin = d.SingBoxBin
	}
	if s.TailscaledBin == "" {
		s.TailscaledBin = d.TailscaledBin
	}
	if s.TailscaleBin == "" {
		s.TailscaleBin = d.TailscaleBin
	}
	if s.WGBin == "" {
		s.WGBin = d.WGBin
	}
	if s.WireGuardGoBin == "" {
		s.WireGuardGoBin = d.WireGuardGoBin
	}
	if s.EasyTierBin == "" {
		s.EasyTierBin = d.EasyTierBin
	}
	if s.IPBin == "" {
		s.IPBin = d.IPBin
	}
	if s.NftBin == "" {
		s.NftBin = d.NftBin
	}
	if s.SystemctlBin == "" {
		s.SystemctlBin = d.SystemctlBin
	}
	if s.PollIntervalSec <= 0 {
		s.PollIntervalSec = d.PollIntervalSec
	}
	if s.DebounceMS <= 0 {
		s.DebounceMS = d.DebounceMS
	}
	if s.VPN.WireGuard.InterfaceName == "" {
		s.VPN.WireGuard.InterfaceName = "wg0"
	}
	if s.VPN.WireGuard.ConfigFile == "" {
		s.VPN.WireGuard.ConfigFile = filepath.Join(s.DataDir, "wireguard", "wg0.conf")
	}
	if s.VPN.EasyTier.DevName == "" {
		s.VPN.EasyTier.DevName = "et0"
	}
}
