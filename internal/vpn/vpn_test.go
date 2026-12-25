package vpn

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"netbox/internal/config"
)

func b64key() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func TestParseWGConfigAndSetconfStrip(t *testing.T) {
	k1 := b64key()
	p1 := b64key()
	psk := b64key()
	txt := `# wg config comment
[Interface]
PrivateKey = ` + k1 + `
Address = 10.8.0.2/24
MTU = 1380
DNS = 10.8.0.1
Table = 52
PostUp = echo "running something with # inside" # trailing comment
ListenPort = 51820

[Peer]
PublicKey = ` + p1 + `
PresharedKey = ` + psk + `
AllowedIPs = 10.8.0.0/24, 192.168.50.0/24
Endpoint = 198.51.100.10:51820
PersistentKeepalive = 25
`
	cfg, err := ParseWGConfig(txt)
	if err != nil {
		t.Fatalf("ParseWGConfig failed: %v", err)
	}
	if cfg.MTU != 1380 || cfg.ListenPort != 51820 || len(cfg.Address) != 1 || len(cfg.Peers) != 1 {
		t.Fatalf("unexpected parsed fields: %+v", cfg)
	}
	sc := BuildSetconf(cfg)
	for _, forbidden := range []string{"Address", "MTU", "DNS", "PostUp", "Table", "running something"} {
		if strings.Contains(sc, forbidden) {
			t.Errorf("wg setconf output must not contain %q:\n%s", forbidden, sc)
		}
	}
	for _, want := range []string{"PrivateKey = " + k1, "ListenPort = 51820", "[Peer]", "PublicKey = " + p1, "PresharedKey = " + psk, "AllowedIPs = 10.8.0.0/24, 192.168.50.0/24", "Endpoint = 198.51.100.10:51820", "PersistentKeepalive = 25"} {
		if !strings.Contains(sc, want) {
			t.Errorf("wg setconf output missing %q:\n%s", want, sc)
		}
	}
}

func TestParseWGConfigValidation(t *testing.T) {
	cases := []string{
		`[Interface]` + "\nPrivateKey = short\n",
		`[Interface]` + "\nPrivateKey = " + b64key() + "\n[Peer]\nPublicKey = bad\nAllowedIPs = 10.0.0.0/8\n",
		`[Interface]` + "\nPrivateKey = " + b64key() + "\n[Peer]\nPublicKey = " + b64key() + "\nAllowedIPs = not-a-cidr\n",
		`[Interface]` + "\nPrivateKey = " + b64key() + "\nBogusKey = 1\n",
	}
	for i, c := range cases {
		if _, err := ParseWGConfig(c); err == nil {
			t.Errorf("case %d expected validation error", i)
		}
	}
}

func TestBuildTailscaleUpArgsSecretNeverInArgv(t *testing.T) {
	ts := config.TailscaleSettings{
		Enable:       true,
		LoginServer:  "https://headscale.example.com",
		AuthKeyFile:  "/var/lib/net-box/secrets/ts-authkey",
		AcceptRoutes: true,
		ExtraArgs:    []string{"--hostname=netbox"},
	}
	args := buildTailscaleUpArgs("/run/net-box/tailscaled.sock", ts)
	joined := strings.Join(args, " ")
	for _, want := range []string{"--accept-dns=false", "--netfilter-mode=off", "--accept-routes=true", "--timeout=15s", "--login-server=https://headscale.example.com", "--auth-key=file=/var/lib/net-box/secrets/ts-authkey"} {
		if !strings.Contains(joined, want) {
			t.Errorf("tailscale up args missing %q: %s", want, joined)
		}
	}
	// User extraArgs must appear after built-ins (last flag wins on override).
	if args[len(args)-1] != "--hostname=netbox" {
		t.Errorf("extraArgs not last: %v", args)
	}
}

func TestBuildEasyTierArgsPeersLastAndNoSecret(t *testing.T) {
	et := config.EasyTierSettings{
		Enable:      true,
		NetworkName: "mesh-test",
		DevName:     "et0",
		Servers:     []string{"tcp://203.0.113.1:11010", "udp://203.0.113.2:11010"},
		ExtraArgs:   []string{"--mtu=1380"},
	}
	args := buildEasyTierArgs(et)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--dhcp=true") || !strings.Contains(joined, "--dev-name=et0") {
		t.Fatalf("expected dhcp & dev-name flags: %v", args)
	}
	// --peers must be followed immediately by exactly the servers (at very end of argv).
	if args[len(args)-3] != "--peers" || args[len(args)-2] != "tcp://203.0.113.1:11010" || args[len(args)-1] != "udp://203.0.113.2:11010" {
		t.Fatalf("--peers must be last variadic group: %v", args)
	}

	et.IPv4 = "10.144.1.5/24"
	args = buildEasyTierArgs(et)
	if !strings.Contains(strings.Join(args, " "), "--ipv4=10.144.1.5/24") {
		t.Fatalf("expected ipv4 flag: %v", args)
	}
}

func TestRedactString(t *testing.T) {
	in := "network_secret = \"my-super-secret\" and key tskey-auth-abcdef123456 here"
	out := redactString(in, "my-super-secret")
	if strings.Contains(out, "my-super-secret") || strings.Contains(out, "tskey-auth-abcdef123456") {
		t.Fatalf("secret leaked in output: %s", out)
	}
}

func TestGenericAdapterStatusIncludesStaticCIDRs(t *testing.T) {
	g := &genericAdapter{
		name:   "nbutextra",
		prefix: []string{"nbutextra-ifname"},
		cfg: config.VPNExtraSettings{
			Enable:            true,
			InterfacePrefixes: []string{"nbutextra-ifname"},
			StaticCIDRs:       []string{"10.199.1.0/24"},
		},
	}
	st := g.Status(context.Background())
	if st.State != "configured" || len(st.CIDRs) != 1 || st.CIDRs[0] != "10.199.1.0/24" {
		t.Fatalf("expected configured state with static CIDRs, got %+v", st)
	}
	g.cfg.Enable = false
	st = g.Status(context.Background())
	if st.State != "disabled" || len(st.CIDRs) != 0 {
		t.Fatalf("disabled generic adapter must not report active CIDRs, got %+v", st)
	}
}
