package vpn

import (
	"context"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"netbox/internal/config"
)

type EasyTierAdapter struct {
	worker sync.WaitGroup
	s      config.Settings
	secret string

	mu     sync.Mutex
	proc   *managedProc
	cancel context.CancelFunc
	st     Status
}

func newEasyTierAdapter(s config.Settings) *EasyTierAdapter {
	return &EasyTierAdapter{
		s: s,
		st: Status{
			Name:       "easytier",
			Enabled:    true,
			State:      "starting",
			Interfaces: []string{s.VPN.EasyTier.DevName},
		},
	}
}

func (e *EasyTierAdapter) Name() string { return "easytier" }

func (e *EasyTierAdapter) Status(context.Context) Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st
}

func (e *EasyTierAdapter) Contribution(context.Context) Contribution {
	return Contribution{}
}

// buildEasyTierArgs builds non-secret CLI arguments. The network secret is NEVER placed on argv;
// it is passed via ET_NETWORK_SECRET environment variable. --peers (variadic) is always placed
// LAST so user extraArgs flags are never swallowed into the peer list.
func buildEasyTierArgs(et config.EasyTierSettings) []string {
	name := et.NetworkName
	if name == "" {
		name = "netbox"
	}
	dev := et.DevName
	if dev == "" {
		dev = "et0"
	}
	args := []string{
		"--network-name=" + name,
		"--dev-name=" + dev,
	}
	if et.IPv4 != "" {
		args = append(args, "--ipv4="+et.IPv4)
	} else {
		args = append(args, "--dhcp=true")
	}
	args = append(args, et.ExtraArgs...)
	if len(et.Servers) > 0 {
		args = append(args, "--peers")
		args = append(args, et.Servers...)
	}
	return args
}

func (e *EasyTierAdapter) Start(ctx context.Context) error {
	if e.s.VPN.EasyTier.NetworkSecretFile != "" {
		sec, err := readSecretFile(e.s.VPN.EasyTier.NetworkSecretFile)
		if err != nil {
			log.Printf("vpn/easytier: read networkSecretFile: %v", err)
			e.setStatus("degraded", "cannot read networkSecretFile: "+err.Error())
			return err
		}
		e.secret = sec
	}

	runCtx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	e.cancel = cancel
	e.mu.Unlock()

	e.worker.Add(1)
	go func() {
		defer e.worker.Done()
		defer func() {
			e.mu.Lock()
			p := e.proc
			e.proc = nil
			e.mu.Unlock()
			if p != nil {
				_ = p.Stop(context.Background())
			}
		}()

		backoff := 2 * time.Second
		for runCtx.Err() == nil {
			// EasyTier logs its merged config on startup (including network_secret); our redactWriter
			// strips the exact secret string from all log lines before they reach journald.
			w := newRedactWriter("easytier", e.secret)
			env := []string{}
			if e.secret != "" {
				env = append(env, "ET_NETWORK_SECRET="+e.secret)
			}
			argv := append([]string{e.s.EasyTierBin}, buildEasyTierArgs(e.s.VPN.EasyTier)...)
			p, err := startManaged("easytier", argv, env, "", w, w)
			if err != nil {
				log.Printf("vpn/easytier: start easytier-core failed: %v", err)
				e.setStatus("degraded", "start failed: "+err.Error())
				select {
				case <-runCtx.Done():
					return
				case <-time.After(backoff):
					backoff = minDur(backoff*2, 30*time.Second)
					continue
				}
			}
			e.mu.Lock()
			e.proc = p
			e.mu.Unlock()

			ticker := time.NewTicker(2 * time.Second)
		loop:
			for {
				select {
				case <-runCtx.Done():
					ticker.Stop()
					return
				case <-p.Done():
					ticker.Stop()
					break loop
				case <-ticker.C:
					dev := e.s.VPN.EasyTier.DevName
					if _, err := net.InterfaceByName(dev); err == nil {
						e.setStatus("running", "easytier-core active, TUN "+dev+" ready")
					} else {
						e.setStatus("starting", "easytier-core running (pid="+strconv.Itoa(p.PID())+"), waiting for TUN "+dev)
					}
				}
			}
			backoff = minDur(backoff*2, 30*time.Second)
			select {
			case <-runCtx.Done():
				return
			case <-time.After(backoff):
			}
		}
	}()
	return nil
}

func (e *EasyTierAdapter) setStatus(state, detail string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.st.State = state
	e.st.Detail = detail
	dev := e.s.VPN.EasyTier.DevName
	e.st.Interfaces = []string{dev}
	if p := e.proc; p != nil {
		e.st.PID = p.PID()
	}
}

func (e *EasyTierAdapter) Stop(ctx context.Context) error {
	e.mu.Lock()
	cancel := e.cancel
	e.cancel = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	e.worker.Wait()
	e.mu.Lock()
	e.st.State = "stopped"
	e.st.PID = 0
	e.mu.Unlock()
	return nil
}
