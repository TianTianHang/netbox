package vpn

import (
	"context"
	"netbox/internal/config"
	"testing"
)

type fakeAdapter struct {
	disabledAdapter
	running bool
}

func (a *fakeAdapter) Start(context.Context) error { a.running = true; return nil }
func (a *fakeAdapter) Stop(context.Context) error  { a.running = false; return nil }
func (a *fakeAdapter) Status(context.Context) Status {
	return Status{Name: a.name, Enabled: true, State: "degraded"}
}

func TestPausePersistsButFailureDoesNotRelease(t *testing.T) {
	s := config.DefaultSettings()
	s.DataDir = t.TempDir()
	ctx := context.Background()
	a := &fakeAdapter{disabledAdapter: disabledAdapter{"test"}}
	start := func() *Manager {
		m := NewManager(s)
		m.adapters = append(m.adapters, a)
		if err := m.LoadIntent(); err != nil {
			t.Fatal(err)
		}
		if err := m.StartAll(ctx); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := start()
	if !m.Statuses(ctx)[3].Desired {
		t.Fatal("failure released desired VPN")
	}
	if err := m.SetDesired(ctx, "wireguard", true); err == nil {
		t.Fatal("enabled undeclared VPN")
	}
	if err := m.SetDesired(ctx, "test", false); err != nil {
		t.Fatal(err)
	}
	m = start()
	if a.running || m.Statuses(ctx)[3].Desired {
		t.Fatal("pause lost")
	}
	if err := m.SetDesired(ctx, "test", true); err != nil || !a.running {
		t.Fatal(err)
	}
}

func TestUnownedLinkIsNotAdopted(t *testing.T) {
	s := config.DefaultSettings()
	s.RunDir = t.TempDir()
	w := newWireGuardAdapter(s)
	if err := w.checkOwnership("lo", false); err == nil {
		t.Fatal("unowned interface accepted")
	}
}
