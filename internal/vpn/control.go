package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Only operator pauses persist. A missing interface or failed process must
// never be interpreted as consent to release protected destinations.
func (m *Manager) LoadIntent() error {
	b, err := os.ReadFile(m.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var paused map[string]bool
	if err = json.Unmarshal(b, &paused); err != nil {
		return err
	}
	if paused != nil {
		m.paused = paused
	}
	return nil
}

func (m *Manager) persist() error {
	b, err := json.Marshal(m.paused)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(m.path), ".intent-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), m.path)
}

func (m *Manager) switchAdapter(ctx context.Context, a Adapter, on bool) error {
	if g, ok := a.(*genericAdapter); ok {
		if !g.cfg.Managed {
			return fmt.Errorf("external adapter %s has no managed unit", a.Name())
		}
		action := "stop"
		if on {
			action = "start"
		}
		_, err := runCommand(ctx, 15*time.Second, []string{m.systemctl, action, "net-box-vpn-" + a.Name() + ".service"}, nil)
		return err
	}
	if on {
		return a.Start(m.ctx)
	}
	return a.Stop(ctx)
}

func (m *Manager) SetDesired(ctx context.Context, name string, on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started || m.ctx.Err() != nil {
		return fmt.Errorf("manager not running")
	}
	for _, a := range m.adapters {
		if a.Name() != name {
			continue
		}
		if !a.Status(ctx).Enabled {
			return fmt.Errorf("%s disabled by NixOS", name)
		}
		if !m.paused[name] == on {
			return nil
		}
		// Commit a pause only after shutdown succeeds. A failed start keeps
		// the last confirmed intent so the operator can retry safely.
		if err := m.switchAdapter(ctx, a, on); err != nil {
			return err
		}
		m.paused[name] = !on
		if err := m.persist(); err != nil {
			m.paused[name] = on
			rollback, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if undo := m.switchAdapter(rollback, a, !on); undo != nil {
				return fmt.Errorf("persist: %v, rollback: %w", err, undo)
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("unknown VPN %q", strings.TrimSpace(name))
}
