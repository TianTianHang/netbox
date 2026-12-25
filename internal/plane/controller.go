package plane

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"netbox/internal/config"
	"netbox/internal/netwatch"
	"netbox/internal/vpn"
)

type Controller struct {
	s       config.Settings
	watcher *netwatch.Watcher
	vpns    *vpn.Manager
	mu      sync.RWMutex
	report  Report
}

func New(s config.Settings, w *netwatch.Watcher, v *vpn.Manager) *Controller {
	return &Controller{s: s, watcher: w, vpns: v, report: Report{Error: "initializing"}}
}
func (c *Controller) Report() Report { c.mu.RLock(); defer c.mu.RUnlock(); return c.report }

func probe(ctx context.Context, p Candidate, addr string, automatic bool) bool {
	a, err := netip.ParseAddrPort(addr)
	if err != nil || !a.Addr().Is4() || a.Port() == 0 {
		return false
	}
	d := net.Dialer{Timeout: 1200 * time.Millisecond, Control: func(_, _ string, raw syscall.RawConn) error {
		var e error
		if err := raw.Control(func(fd uintptr) {
			e = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, p.Path.Device)
			if e == nil {
				e = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, p.Mark)
			}
		}); err != nil {
			return err
		}
		return e
	}}
	conn, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return automatic && errors.Is(err, syscall.ECONNREFUSED)
	}
	conn.Close()
	return true
}

func (c *Controller) reconcile(ctx context.Context) ([]Route, error) {
	s := c.s
	dir := filepath.Join(s.DataDir, "l3")
	histFile := filepath.Join(dir, "learned.json")
	history := History{}
	if err := load(histFile, &history); err != nil {
		return nil, err
	}
	k, err := openKernel(dir, s.NftBin, "netbox_l3")
	if err != nil {
		return nil, err
	}
	snap := c.watcher.Snapshot()
	if snap.UpdatedAt.IsZero() || time.Since(snap.UpdatedAt) > time.Duration(3*s.PollIntervalSec)*time.Second {
		return nil, errors.New("missing or stale netlink snapshot")
	}
	gateways := map[string]string{}
	for _, r := range k.routes {
		if r.Dst == nil || r.Gw == nil || r.Protocol == protocol {
			continue
		}
		for _, iface := range snap.Interfaces {
			if r.LinkIndex == iface.Index {
				gateways[iface.Name+"/"+r.Dst.String()] = r.Gw.String()
			}
		}
	}
	routes := plan(s, history, c.vpns.Statuses(ctx), snap, gateways)
	if err = save(histFile, history); err != nil {
		return nil, err
	}
	used := map[string]bool{}
	type test struct {
		ID   int
		Addr string
		Auto bool
	}
	checks := map[test][]*Candidate{}
	for _, r := range routes {
		for j := range r.Paths {
			p := &r.Paths[j]
			key := p.Path.Device + "/" + p.Path.Gateway
			if !used[key] {
				if _, err = k.ensure(key, p.Path); err != nil {
					return nil, fmt.Errorf("%s: %w", key, err)
				}
				used[key] = true
			}
			p.Mark = k.Leases[key].ID
			addr := s.Routing.Probes[p.Name+"@"+r.CIDR]
			if addr == "" {
				addr = s.Routing.Probes[p.Name]
			}
			auto := addr == ""
			if auto && p.Path.Gateway != "" {
				addr = p.Path.Gateway + ":443"
			}
			if addr != "" {
				t := test{p.Mark, addr, auto}
				checks[t] = append(checks[t], p)
			}
		}
	}
	var wg sync.WaitGroup
	for t, ps := range checks {
		wg.Add(1)
		go func(t test, ps []*Candidate) {
			defer wg.Done()
			ok := probe(ctx, *ps[0], t.Addr, t.Auto)
			for _, p := range ps {
				p.Healthy = ok
			}
		}(t, ps)
	}
	wg.Wait()
	if err = k.commit(ctx, innerRules(s, routes), used); err != nil {
		return nil, err
	}
	return routes, nil
}

func (c *Controller) Run(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, 8*time.Second)
		routes, err := c.reconcile(run)
		cancel()
		c.mu.Lock()
		if err != nil {
			if c.report.Error != err.Error() {
				log.Printf("L3: %v", err)
			}
			c.report.Error = err.Error()
		} else {
			c.report = Report{Routes: routes}
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
