package dnsguard

import (
	"net"
	"netbox/internal/config"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestFiltering(t *testing.T) {
	for name, want := range map[string]bool{"corp.lan": false, "node.CORP.LAN": false, "othercorp.lan": true, "corp.lan.example": true, "example.com": true} {
		q := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}
		for _, l := range strings.Split(name, ".") {
			q = append(q, byte(len(l)))
			q = append(q, l...)
		}
		q = append(q, 0, 0, 1, 0, 1, 1, 2, 3, 4)
		out, ok := filter(q, []string{".corp.lan"})
		if ok != want || len(out) != len(q)-4 || out[11] != 0 || (!want && out[3] != 0x85) {
			t.Fatal(name, out, ok)
		}
	}
	for _, bad := range [][]byte{nil, make([]byte, 20), {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 192, 12, 0, 1, 0, 1}} {
		if out, ok := filter(bad, nil); ok || out != nil {
			t.Fatal("accepted ambiguous packet")
		}
	}
}

func TestActivatedGuard(t *testing.T) {
	if os.Getenv("NETBOX_GUARD_CHILD") == "1" {
		s := config.DefaultSettings()
		s.UpstreamDNS = []string{"127.0.0.29"}
		s.PrivateDomains = []string{".corp"}
		t.Fatal(Serve(s))
	}
	if os.Getenv("NETBOX_TEST_NETLINK") != "1" {
		t.Skip("requires isolated VM with loopback DNS port 53")
	}
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: tcp.Addr().(*net.TCPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tf, err := tcp.File()
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	uf, err := udp.File()
	if err != nil {
		t.Fatal(err)
	}
	defer uf.Close()
	upstream := "127.0.0.29:53"
	l, err := net.Listen("tcp4", upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	u, err := net.ListenPacket("udp4", upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	seen := make(chan string, 2)
	go func() {
		c, e := l.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		b, e := readFrame(c)
		if e == nil {
			seen <- string(b)
			b[2] = 129
			c.Write(framed(b))
		}
	}()
	go func() {
		b := make([]byte, 512)
		n, a, e := u.ReadFrom(b)
		if e == nil {
			seen <- string(b[:n])
			b[2] = 129
			u.WriteTo(b[:n], a)
		}
	}()
	cmd := exec.Command(os.Args[0], "-test.run=^TestActivatedGuard$")
	cmd.ExtraFiles = []*os.File{tf, uf}
	cmd.Env = append(os.Environ(), "NETBOX_GUARD_CHILD=1", "LISTEN_FDS=2")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	for _, network := range []string{"udp4", "tcp4"} {
		for _, d := range []string{"corp", "test"} {
			c, e := net.DialTimeout(network, tcp.Addr().String(), 3*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			c.SetDeadline(time.Now().Add(4 * time.Second))
			q := append([]byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4}, d...)
			q = append(q, 0, 0, 1, 0, 1)
			var b []byte
			if network == "tcp4" {
				c.Write(framed(q))
				b, e = readFrame(c)
			} else {
				c.Write(q)
				b = make([]byte, 512)
				_, e = c.Read(b)
			}
			c.Close()
			if e != nil || len(b) < 12 || (b[3] == 0x85) != (d == "corp") {
				t.Fatalf("%s %s err=%v", network, d, e)
			}
		}
	}
	for i := 0; i < 2; i++ {
		select {
		case msg := <-seen:
			if strings.Contains(msg, "corp") {
				t.Fatal("private DNS escaped")
			}
		case <-time.After(time.Second):
			t.Fatal("public DNS unavailable")
		}
	}
}
