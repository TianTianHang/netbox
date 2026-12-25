package singbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"netbox/internal/config"
)

func TestManagerAtomicApplyHashSkipAndFailureSafety(t *testing.T) {
	d := t.TempDir()
	cfgPath := filepath.Join(d, "config.json")
	m := NewManager("sing-box", d, cfgPath, "", 7895)

	var checks atomic.Int32
	failCheck := false
	var reloads atomic.Int32

	m.SetHooks(func(ctx context.Context, file string) error {
		checks.Add(1)
		if failCheck {
			return errors.New("simulated sing-box check failure")
		}
		b, err := os.ReadFile(file)
		if err != nil || len(b) == 0 {
			return errors.New("temp file unreadable")
		}
		// Check file is NOT live config.json
		if file == cfgPath {
			return errors.New("check must run on temp file, not live config")
		}
		return nil
	}, func() int { return 4242 }, func(pid int) error {
		if pid != 4242 {
			t.Errorf("unexpected pid %d", pid)
		}
		reloads.Add(1)
		return nil
	})
	ready := true
	m.SetReadyFn(func() bool { return ready })

	s := config.DefaultSettings()
	s.SingBoxDir = d

	r1, err := m.Apply(context.Background(), RenderInput{Settings: s, DirectCIDRs: []string{"100.64.0.0/10"}})
	if err != nil || !r1.Changed || !r1.Reloaded {
		t.Fatalf("first apply failed: %+v %v", r1, err)
	}
	if reloads.Load() != 1 || checks.Load() != 1 {
		t.Fatalf("expected 1 reload & 1 check, got reloads=%d checks=%d", reloads.Load(), checks.Load())
	}
	fi, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 config permissions, got %v", fi.Mode().Perm())
	}
	goodBytes, _ := os.ReadFile(cfgPath)

	// No-op apply must skip check & reload completely.
	r2, err := m.Apply(context.Background(), RenderInput{Settings: s, DirectCIDRs: []string{"100.64.0.0/10"}})
	if err != nil || r2.Changed {
		t.Fatalf("expected no-op apply, got %+v %v", r2, err)
	}
	if reloads.Load() != 1 || checks.Load() != 1 {
		t.Fatalf("no-op triggered side effects: reloads=%d checks=%d", reloads.Load(), checks.Load())
	}

	// Failed check must NOT modify config.json and must NOT SIGHUP.
	failCheck = true
	_, err = m.Apply(context.Background(), RenderInput{Settings: s, DirectCIDRs: []string{"10.123.0.0/16"}})
	if err == nil {
		t.Fatal("expected error when check fails")
	}
	afterBytes, _ := os.ReadFile(cfgPath)
	if string(afterBytes) != string(goodBytes) {
		t.Fatal("live config.json was modified on check failure!")
	}
	if reloads.Load() != 1 {
		t.Fatalf("reload called after failed check: %d", reloads.Load())
	}
	st := m.Status()
	if st.LastApplyOK || st.LastError == "" {
		t.Fatalf("status should reflect last failure: %+v", st)
	}
	// Ensure no stray temp files left behind.
	files, _ := filepath.Glob(filepath.Join(d, ".netbox-config-*"))
	if len(files) != 0 {
		t.Fatalf("temp files not cleaned up: %v", files)
	}
	failCheck = false

	// Deferred SIGHUP while listener not ready.
	ready = false
	r3, err := m.Apply(context.Background(), RenderInput{Settings: s, DirectCIDRs: []string{"10.123.0.0/16"}})
	if err != nil || !r3.NeedRetry || r3.Reloaded {
		t.Fatalf("expected NeedRetry without reload when listener not ready: %+v %v", r3, err)
	}
	if reloads.Load() != 1 {
		t.Fatalf("reload happened before listener ready: %d", reloads.Load())
	}
	// Once listener ready, re-applying same input must still reload because lastHash was not set.
	ready = true
	r4, err := m.Apply(context.Background(), RenderInput{Settings: s, DirectCIDRs: []string{"10.123.0.0/16"}})
	if err != nil || !r4.Reloaded {
		t.Fatalf("expected reload after listener ready: %+v %v", r4, err)
	}
	if reloads.Load() != 2 {
		t.Fatalf("expected 2 reloads total, got %d", reloads.Load())
	}
}

func TestManagerRealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("SING_BOX_BIN")
	if bin == "" {
		t.Skip("SING_BOX_BIN not set")
	}
	d := t.TempDir()
	cfgPath := filepath.Join(d, "config.json")
	m := NewManager(bin, d, cfgPath, "", 7895) // real checkFn runs `sing-box check`
	m.SetHooks(nil, func() int { return 0 }, func(int) error { return nil })

	for _, mode := range []string{"tproxy", "tun"} {
		s := config.DefaultSettings()
		s.TransparentMode = mode
		s.SingBoxDir = d
		if _, err := m.Apply(context.Background(), RenderInput{
			Settings:    s,
			DirectCIDRs: []string{"100.64.0.0/10", "10.10.0.0/16"},
			PrivateGroups: []PrivateGroup{
				{Domains: []string{".ts.net"}, Servers: []string{"100.100.100.100"}},
			},
		}); err != nil {
			t.Fatalf("real sing-box check failed for mode %s: %v", mode, err)
		}
	}

	// Invalid inbound address must fail real `sing-box check` and preserve previous config.
	prev, _ := os.ReadFile(cfgPath)
	bad := config.DefaultSettings()
	bad.TransparentMode = "tun"
	bad.TunAddress = "not-an-ip-address/xx"
	bad.SingBoxDir = d
	if _, err := m.Apply(context.Background(), RenderInput{Settings: bad}); err == nil {
		t.Fatal("expected real sing-box check to reject invalid tun address")
	}
	now, _ := os.ReadFile(cfgPath)
	if string(prev) != string(now) {
		t.Fatal("config.json changed after real sing-box check failure")
	}
}

func TestFailedHUPRestoresPreviousFile(t *testing.T) {
	d := t.TempDir()
	file := filepath.Join(d, "config.json")
	m := NewManager("", d, file, "", 7895)
	fail := false
	m.SetHooks(func(context.Context, string) error { return nil }, func() int { return 42 }, func(int) error {
		if fail {
			return errors.New("signal rejected")
		}
		return nil
	})
	m.SetReadyFn(func() bool { return true })
	s := config.DefaultSettings()
	s.SingBoxDir = d
	if _, err := m.Apply(context.Background(), RenderInput{Settings: s}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(file)
	fail = true
	s.ProxyPort++
	r, err := m.Apply(context.Background(), RenderInput{Settings: s})
	if err == nil || r.Applied || !r.NeedRetry {
		t.Fatal(r, err)
	}
	after, _ := os.ReadFile(file)
	if string(before) != string(after) {
		t.Fatal("failed HUP left new config on disk")
	}
}

func TestPrivateProxyResolverAndNoReloadOnRouteChange(t *testing.T) {
	bin := os.Getenv("SING_BOX_BIN")
	if bin == "" {
		t.Skip("SING_BOX_BIN not set")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "config.json")
	m := NewManager(bin, dir, file, "", 7895)
	m.SetHooks(nil, func() int { return 42 }, func(int) error { return nil })
	m.SetReadyFn(func() bool { return true })
	s := config.DefaultSettings()
	s.Routing.Enabled = true
	s.SingBoxDir = dir
	overlay := `{"outbounds":[{"type":"socks","tag":"mesh","server":"proxy.ts.net","server_port":1080}],"route_rules":[{"domain_suffix":["example.com"],"action":"route","outbound":"mesh"}],"final":"mesh"}`
	if err := os.WriteFile(filepath.Join(dir, "outbounds.json"), []byte(overlay), 0600); err != nil {
		t.Fatal(err)
	}
	for i, c := range []string{"10.20.0.0/16", "10.31.0.0/16"} {
		r, err := m.Apply(context.Background(), RenderInput{Settings: s, DirectCIDRs: []string{c}})
		if err != nil || r.Reloaded != (i == 0) {
			t.Fatal(i, r, err)
		}
	}
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), `"domain_resolver": "private-dns-1-1"`) {
		t.Fatal("private proxy resolved via bootstrap")
	}
}
