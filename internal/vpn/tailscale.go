package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"netbox/internal/config"
)

type TailscaleAdapter struct {
	worker sync.WaitGroup
	s      config.Settings
	sock   string
	stDir  string

	mu        sync.Mutex
	proc      *managedProc
	cancel    context.CancelFunc
	upApplied bool
	magicDNS  string
	st        Status
}

func newTailscaleAdapter(s config.Settings) *TailscaleAdapter {
	return &TailscaleAdapter{
		s:     s,
		sock:  filepath.Join(s.RunDir, "tailscaled.sock"),
		stDir: filepath.Join(s.DataDir, "tailscale"),
		st: Status{
			Name:       "tailscale",
			Enabled:    true,
			State:      "starting",
			Interfaces: []string{"tailscale0"},
		},
	}
}

func (t *TailscaleAdapter) Name() string { return "tailscale" }

func (t *TailscaleAdapter) Status(context.Context) Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.st
}

func (t *TailscaleAdapter) Contribution(context.Context) Contribution {
	t.mu.Lock()
	defer t.mu.Unlock()
	// 100.64.0.0/10 is Tailscale's fixed CGNAT IPv4 pool; include it once so mesh IPs always
	// bypass any proxy outbound and go direct (compactCIDRs in singbox drops redundant /32s).
	c := []string{"100.64.0.0/10"}
	var doms []string
	if t.magicDNS != "" {
		doms = append(doms, t.magicDNS)
	}
	return Contribution{CIDRs: c, PrivateDomains: doms}
}

// buildTailscaleUpArgs constructs `tailscale` arguments. Auth key is passed as
// `--auth-key=file:<path>` (supported by tailscale >=1.46) so secret material never appears
// in the process argv. --accept-dns=false and --netfilter-mode=off keep DNS and container
// nftables fully under netboxd/sing-box control.
func buildTailscaleUpArgs(socket string, ts config.TailscaleSettings) []string {
	args := []string{
		"--socket=" + socket,
		"up",
		"--accept-dns=false",
		"--netfilter-mode=off",
		"--accept-routes=" + strconv.FormatBool(ts.AcceptRoutes),
		"--timeout=15s",
	}
	if ts.LoginServer != "" {
		args = append(args, "--login-server="+ts.LoginServer)
	}
	if ts.AuthKeyFile != "" {
		args = append(args, "--auth-key=file="+ts.AuthKeyFile)
	}
	args = append(args, ts.ExtraArgs...)
	return args
}

type tsStatusJSON struct {
	BackendState   string   `json:"BackendState"`
	MagicDNSSuffix string   `json:"MagicDNSSuffix"`
	TailscaleIPs   []string `json:"TailscaleIPs"`
	Self           struct {
		TailscaleIPs []string `json:"TailscaleIPs"`
	} `json:"Self"`
}

func (t *TailscaleAdapter) tsStatus(ctx context.Context) (tsStatusJSON, error) {
	var out tsStatusJSON
	argv := []string{t.s.TailscaleBin, "--socket=" + t.sock, "status", "--json"}
	stdout, err := runCommandStdout(ctx, 8*time.Second, argv)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		return out, err
	}
	return out, nil
}

func (t *TailscaleAdapter) ensureDaemon(ctx context.Context) error {
	t.mu.Lock()
	if t.proc != nil && t.proc.PID() != 0 {
		t.mu.Unlock()
		return nil
	}
	t.mu.Unlock()

	_ = os.MkdirAll(t.stDir, 0o700)
	_ = os.MkdirAll(t.s.RunDir, 0o755)
	// Remove stale socket left from unclean exit before starting fresh tailscaled.
	_ = os.Remove(t.sock)

	w := newRedactWriter("tailscaled")
	argv := []string{
		t.s.TailscaledBin,
		"--state=" + filepath.Join(t.stDir, "tailscaled.state"),
		"--statedir=" + t.stDir,
		"--socket=" + t.sock,
		"--tun=tailscale0",
	}
	p, err := startManaged("tailscaled", argv, nil, t.stDir, w, w)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.proc = p
	t.upApplied = false
	t.mu.Unlock()
	return nil
}

func (t *TailscaleAdapter) Start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	t.mu.Lock()
	t.cancel = cancel
	t.mu.Unlock()

	t.worker.Add(1)
	go func() {
		defer t.worker.Done()
		defer func() {
			t.mu.Lock()
			p := t.proc
			t.proc = nil
			t.mu.Unlock()
			if p != nil {
				_ = p.Stop(context.Background())
			}
		}()

		failBackoff := 2 * time.Second
		for runCtx.Err() == nil {
			if err := t.ensureDaemon(runCtx); err != nil {
				log.Printf("vpn/tailscale: start tailscaled failed: %v", err)
			}

			t.mu.Lock()
			t.upApplied = false
			t.mu.Unlock()
		watchLoop:
			for runCtx.Err() == nil {
				p := func() *managedProc {
					t.mu.Lock()
					defer t.mu.Unlock()
					return t.proc
				}()
				if p == nil {
					break watchLoop
				}
				select {
				case <-runCtx.Done():
					return
				case <-p.Done():
					log.Printf("vpn/tailscale: tailscaled exited; restarting in %s", failBackoff)
					t.mu.Lock()
					t.upApplied = false
					t.mu.Unlock()
					select {
					case <-runCtx.Done():
						return
					case <-time.After(failBackoff):
					}
					failBackoff = minDur(failBackoff*2, 30*time.Second)
					break watchLoop
				case <-time.After(2 * time.Second):
				}
				if runCtx.Err() != nil {
					return
				}

				st, err := t.tsStatus(runCtx)
				t.mu.Lock()
				if err == nil && st.MagicDNSSuffix != "" {
					t.magicDNS = st.MagicDNSSuffix
				}
				upApplied := t.upApplied
				t.mu.Unlock()

				if err != nil {
					t.setStatus("starting", "waiting for tailscaled local socket: "+err.Error())
					continue
				}
				failBackoff = 2 * time.Second
				if st.BackendState == "Running" && upApplied {
					ips := st.TailscaleIPs
					if len(ips) == 0 {
						ips = st.Self.TailscaleIPs
					}
					t.setStatus("running", fmt.Sprintf("BackendState=Running, mesh IPs=%v", ips))
					continue
				}
				if st.BackendState == "NeedsLogin" && t.s.VPN.Tailscale.AuthKeyFile == "" {
					t.setStatus("degraded", "Tailscale needs login: provide vpn.tailscale.authKeyFile or run 'tailscale --socket="+t.sock+" login' inside the container")
					select {
					case <-runCtx.Done():
						return
					case <-time.After(10 * time.Second):
					}
					continue
				}

				upArgs := buildTailscaleUpArgs(t.sock, t.s.VPN.Tailscale)
				argv := append([]string{t.s.TailscaleBin}, upArgs...)
				_, uerr := runCommand(runCtx, 45*time.Second, argv, nil)
				if uerr != nil {
					t.setStatus("degraded", "tailscale up failed: "+redactString(uerr.Error()))
					select {
					case <-runCtx.Done():
						return
					case <-time.After(8 * time.Second):
					}
					continue
				}
				t.mu.Lock()
				t.upApplied = true
				t.mu.Unlock()
				t.setStatus("running", "tailscale up applied (accept-dns=false, netfilter-mode=off)")
			}
		}
	}()
	return nil
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func (t *TailscaleAdapter) setStatus(state, detail string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.st.State = state
	t.st.Detail = detail
	t.st.Interfaces = interfacesByPrefix([]string{"tailscale"})
	if len(t.st.Interfaces) == 0 {
		t.st.Interfaces = []string{"tailscale0"}
	}
	if p := t.proc; p != nil {
		t.st.PID = p.PID()
	}
}

func (t *TailscaleAdapter) Stop(ctx context.Context) error {
	t.mu.Lock()
	cancel := t.cancel
	t.cancel = nil
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	t.worker.Wait()
	t.mu.Lock()
	t.st.State = "stopped"
	t.st.PID = 0
	t.mu.Unlock()
	return nil
}
