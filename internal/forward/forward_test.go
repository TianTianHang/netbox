package forward

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"netbox/internal/config"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return p
}

func startTCPEcho(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
}

func TestTCPReverseForwardAndPersistence(t *testing.T) {
	hostIP, hostPort := startTCPEcho(t)
	d := t.TempDir()
	m := NewManager(hostIP, d, []int{9090, 7895, 53})
	defer m.Close()

	if err := m.ApplyDeclared([]config.ForwardSpec{{Protocol: "tcp", ListenPort: freePort(t), HostPort: hostPort}}); err != nil {
		t.Fatal(err)
	}
	declaredPort := m.List()[0].ListenPort

	lp := freePort(t)
	if err := m.Add(config.ForwardSpec{Protocol: "TCP", ListenPort: lp, HostPort: hostPort}); err != nil {
		t.Fatalf("Add forward: %v", err)
	}

	// Connect to forwarder and verify echo roundtrip.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(lp)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial forwarder: %v", err)
	}
	_, _ = conn.Write([]byte("ping-through-netbox"))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "ping-through-netbox" {
		t.Fatalf("TCP echo mismatch: got %q err=%v", buf[:n], err)
	}
	_ = conn.Close()

	// Validation checks.
	if err := m.Add(config.ForwardSpec{Protocol: "tcp", ListenPort: 9090, HostPort: hostPort}); err == nil {
		t.Fatal("reserved port 9090 should be rejected")
	}
	if err := m.Add(config.ForwardSpec{Protocol: "tcp", ListenPort: declaredPort, HostPort: hostPort}); err == nil {
		t.Fatal("conflicting declarative port should be rejected")
	}
	if _, err := m.Remove("tcp", declaredPort); err == nil {
		t.Fatal("removing declarative forward via API should fail")
	}

	// Persistence: close manager, reopen on same dataDir, listener comes back.
	m.Close()
	m2 := NewManager(hostIP, d, []int{9090, 7895, 53})
	defer m2.Close()
	list := m2.List()
	foundCustom := false
	for _, s := range list {
		if s.Protocol == "TCP" && s.ListenPort == lp && s.Source == "api" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("persisted API forward not restored after restart: %+v", list)
	}

	// Remove -> listener closed (dial should fail).
	removed, err := m2.Remove("tcp", lp)
	if err != nil || !removed {
		t.Fatalf("Remove failed: %v removed=%v", err, removed)
	}
	time.Sleep(100 * time.Millisecond)
	c2, derr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(lp)), 500*time.Millisecond)
	if derr == nil {
		_ = c2.Close()
		t.Fatal("listener still accepting after Remove")
	}
}

func TestUDPReverseForward(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	hostPort := pc.LocalAddr().(*net.UDPAddr).Port
	m := NewManager("127.0.0.1", t.TempDir(), nil)
	defer m.Close()

	lp := freePort(t)
	if err := m.Add(config.ForwardSpec{Protocol: "udp", ListenPort: lp, HostPort: hostPort}); err != nil {
		t.Fatal(err)
	}

	// Dial local UDP socket and send datagrams through forwarder.
	client, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: lp})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	for i := 0; i < 2; i++ {
		msg := fmt.Sprintf("udp-packet-%d", i)
		_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := client.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 256)
		n, err := client.Read(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("UDP echo mismatch on iter %d: %q err=%v", i, buf[:n], err)
		}
	}
}

func TestDeclarationWinsOnRestart(t *testing.T) {
	d := t.TempDir()
	port := freePort(t)
	saved := config.ForwardSpec{Protocol: "tcp", ListenPort: port, HostPort: 22}
	m := NewManager("127.0.0.1", d, nil)
	if err := m.Add(saved); err != nil {
		t.Fatal(err)
	}
	m.Close()
	declared := saved
	declared.HostPort = 23
	m, err := NewConfigured("127.0.0.1", d, nil, []config.ForwardSpec{declared})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if got := m.List(); len(got) != 1 || got[0].Source != "nixos" || got[0].HostPort != 23 {
		t.Fatal(got)
	}
	if err := m.ApplyDeclared(nil); err != nil {
		t.Fatal(err)
	}
	if got := m.List(); len(got) != 1 || got[0].Source != "api" || got[0].HostPort != 22 {
		t.Fatal(got)
	}
}
