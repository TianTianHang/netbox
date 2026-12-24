package vpn

import (
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
)

type WGPeer struct {
	PublicKey           string
	PresharedKey        string
	AllowedIPs          []string
	Endpoint            string
	PersistentKeepalive int
}

type WGConfig struct {
	PrivateKey string
	Address    []string
	ListenPort int
	MTU        int
	DNS        []string // recorded only; never written to /etc/resolv.conf by netboxd
	Peers      []WGPeer
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func validWGKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	return err == nil && len(b) == 32
}

func validPort(p int) bool {
	return p >= 0 && p <= 65535
}

// ParseWGConfig parses a standard WireGuard / wg-quick INI config file.
// wg-quick-only directives (Address, DNS, MTU, PostUp, Table, etc.) are never executed as shell;
// Address/MTU are applied directly via `ip`, and DNS/Table/PreUp/PostUp are intentionally ignored.
func ParseWGConfig(content string) (*WGConfig, error) {
	cfg := &WGConfig{}
	section := ""
	seenInterface := false

	lines := strings.Split(content, "\n")
	for ln, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		// Strip comments (# or ;) outside keys; base64 keys never contain # or ;.
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch sec {
			case "interface":
				if seenInterface {
					return nil, fmt.Errorf("line %d: duplicate [Interface] section", ln+1)
				}
				seenInterface = true
				section = "interface"
			case "peer":
				cfg.Peers = append(cfg.Peers, WGPeer{})
				section = "peer"
			default:
				return nil, fmt.Errorf("line %d: unsupported section [%s]", ln+1, sec)
			}
			continue
		}
		if section == "" {
			return nil, fmt.Errorf("line %d: key/value before any section header", ln+1)
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", ln+1)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])

		if section == "interface" {
			switch key {
			case "privatekey":
				cfg.PrivateKey = val
			case "address":
				cfg.Address = append(cfg.Address, splitList(val)...)
			case "listenport":
				p, err := strconv.Atoi(val)
				if err != nil || !validPort(p) {
					return nil, fmt.Errorf("line %d: invalid ListenPort %q", ln+1, val)
				}
				cfg.ListenPort = p
			case "mtu":
				m, err := strconv.Atoi(val)
				if err != nil || m < 576 || m > 65535 {
					return nil, fmt.Errorf("line %d: invalid MTU %q", ln+1, val)
				}
				cfg.MTU = m
			case "dns":
				cfg.DNS = append(cfg.DNS, splitList(val)...)
			case "table", "preup", "postup", "predown", "postdown", "fwmark", "saveconfig":
				// Deliberately ignored: no arbitrary shell, no resolv.conf overwrite, no default-route hijack.
			default:
				return nil, fmt.Errorf("line %d: unrecognized [Interface] key %q", ln+1, key)
			}
		} else {
			peer := &cfg.Peers[len(cfg.Peers)-1]
			switch key {
			case "publickey":
				peer.PublicKey = val
			case "presharedkey":
				peer.PresharedKey = val
			case "allowedips":
				peer.AllowedIPs = append(peer.AllowedIPs, splitList(val)...)
			case "endpoint":
				peer.Endpoint = val
			case "persistentkeepalive":
				v, err := strconv.Atoi(val)
				if err != nil || v < 0 || v > 65535 {
					return nil, fmt.Errorf("line %d: invalid PersistentKeepalive %q", ln+1, val)
				}
				peer.PersistentKeepalive = v
			default:
				return nil, fmt.Errorf("line %d: unrecognized [Peer] key %q", ln+1, key)
			}
		}
	}

	if !seenInterface {
		return nil, fmt.Errorf("missing [Interface] section")
	}
	if !validWGKey(cfg.PrivateKey) {
		return nil, fmt.Errorf("PrivateKey must be a base64-encoded 32-byte key")
	}
	for _, a := range cfg.Address {
		if _, _, err := net.ParseCIDR(a); err != nil {
			return nil, fmt.Errorf("invalid Address CIDR %q: %w", a, err)
		}
	}
	for i, p := range cfg.Peers {
		if !validWGKey(p.PublicKey) {
			return nil, fmt.Errorf("peer %d: invalid PublicKey", i+1)
		}
		if p.PresharedKey != "" && !validWGKey(p.PresharedKey) {
			return nil, fmt.Errorf("peer %d: invalid PresharedKey", i+1)
		}
		if len(p.AllowedIPs) == 0 {
			return nil, fmt.Errorf("peer %d: AllowedIPs is empty", i+1)
		}
		for _, c := range p.AllowedIPs {
			if _, _, err := net.ParseCIDR(c); err != nil {
				return nil, fmt.Errorf("peer %d: invalid AllowedIPs CIDR %q: %w", i+1, c, err)
			}
		}
	}
	return cfg, nil
}

// BuildSetconf renders the exact INI format expected by `wg setconf` (verified against
// wireguard-tools 1.0.20250521 `wg setconf` / `wg showconf`): base64 keys, only native wg
// fields, repeated [Peer] sections, AllowedIPs separated by ", ".
func BuildSetconf(cfg *WGConfig) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + strings.TrimSpace(cfg.PrivateKey) + "\n")
	if cfg.ListenPort > 0 {
		b.WriteString(fmt.Sprintf("ListenPort = %d\n", cfg.ListenPort))
	}
	for _, p := range cfg.Peers {
		b.WriteString("\n[Peer]\n")
		b.WriteString("PublicKey = " + strings.TrimSpace(p.PublicKey) + "\n")
		if p.PresharedKey != "" {
			b.WriteString("PresharedKey = " + strings.TrimSpace(p.PresharedKey) + "\n")
		}
		b.WriteString("AllowedIPs = " + strings.Join(p.AllowedIPs, ", ") + "\n")
		if p.Endpoint != "" {
			b.WriteString("Endpoint = " + p.Endpoint + "\n")
		}
		if p.PersistentKeepalive > 0 {
			b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", p.PersistentKeepalive))
		}
	}
	return b.String()
}
