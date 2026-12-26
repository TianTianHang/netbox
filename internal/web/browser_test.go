//go:build browser

package web

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"

	"netbox/internal/plane"
	"netbox/internal/vpn"
)

// Only the adapter and route observations are simulated. The embedded page,
// request checks, status serialization and forward manager are real.
type browserVPN struct{ paused atomic.Bool }

func (v *browserVPN) Statuses(context.Context) []vpn.Status {
	state := "running"
	paused := v.paused.Load()
	if paused {
		state = "stopped"
	}
	return []vpn.Status{{
		Name: "primary", Enabled: true, Desired: !paused, Managed: true,
		State: state, Interfaces: []string{"wg0"},
	}}
}

func (v *browserVPN) SetDesired(_ context.Context, name string, enabled bool) error {
	if name != "primary" {
		return fmt.Errorf("unexpected VPN %q", name)
	}
	v.paused.Store(!enabled)
	return nil
}

func TestConsoleBrowser(t *testing.T) {
	deps, calls := testDependencies(t, true)
	adapter := &browserVPN{}
	deps.VPN = adapter
	deps.Plane = func() plane.Report {
		return plane.Report{Routes: []plane.Route{
			{CIDR: "10.9.0.0/24", Paths: []plane.Candidate{
				{Name: "primary", Healthy: !adapter.paused.Load()},
				{Name: "backup", Healthy: true},
			}},
			{CIDR: "10.10.0.0/24", Paths: []plane.Candidate{{Name: "unavailable"}}},
		}}
	}

	ts := httptest.NewUnstartedServer(nil)
	ts.Config.Handler = Local(NewServer(deps).Handler(), "127.0.0.1", ts.Listener.Addr().String())
	ts.Start()
	defer ts.Close()
	cmd := exec.Command("python3", "../../tests/console.py", ts.URL, strconv.Itoa(deps.Settings.ManagementPort))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(calls) != 1 || adapter.paused.Load() || len(deps.Forwards.List()) != 1 {
		t.Fatal("expected one reconcile, VPN restored and only the declared mapping left")
	}
}
