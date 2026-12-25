// Package dnsguard filters conventional host queries only while container DNS
// is unavailable. It has no cache, FakeIP, VPN configuration or routing engine.
package dnsguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"netbox/internal/config"
)

var be = binary.BigEndian

// Reject compressed, multi-question and non-standard requests. Rebuild the
// forwarded packet from one question, never copying extra sections verbatim.
func filter(b []byte, blocked []string) ([]byte, bool) {
	if len(b) < 17 || b[2]&0xf8 != 0 || be.Uint16(b[4:]) != 1 {
		return nil, false
	}
	var labels []string
	off := 12
	for {
		if off >= len(b) || off > 266 {
			return nil, false
		}
		n := int(b[off])
		off++
		if n == 0 {
			break
		}
		if n > 63 || off+n > len(b) {
			return nil, false
		}
		label := string(b[off : off+n])
		if strings.ContainsAny(label, ".\\\x00") {
			return nil, false
		}
		labels = append(labels, label)
		off += n
	}
	if off+4 > len(b) || be.Uint16(b[off+2:]) != 1 {
		return nil, false
	}
	q := append([]byte{}, b[:off+4]...)
	clear(q[6:12])
	name := strings.ToLower(strings.Join(labels, "."))
	for _, d := range blocked {
		d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
		if d != "" && (name == d || strings.HasSuffix(name, "."+d)) {
			q[2] |= 0x80
			q[3] = 0x85 // REFUSED
			return q, false
		}
	}
	return q, true
}

func readFrame(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := be.Uint16(size[:])
	if n < 12 {
		return nil, errors.New("short DNS message")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
func framed(b []byte) []byte { return append(be.AppendUint16(nil, uint16(len(b))), b...) }

func answer(s config.Settings, network string, b []byte) []byte {
	q, public := filter(b, append(append([]string{}, s.PrivateDomains...), s.Routing.LocalDomains...))
	if !public {
		return q
	}
	for _, up := range s.UpstreamDNS {
		c, err := net.DialTimeout(network, net.JoinHostPort(up, "53"), 2*time.Second)
		if err != nil {
			continue
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		var resp []byte
		if network == "tcp4" {
			if _, err = c.Write(framed(q)); err == nil {
				resp, err = readFrame(c)
			}
		} else {
			if _, err = c.Write(q); err == nil {
				var n int
				resp = make([]byte, 65535)
				n, err = c.Read(resp)
				resp = resp[:n]
			}
		}
		c.Close()
		if err == nil && len(resp) >= 12 && be.Uint16(resp) == be.Uint16(q) && resp[2]&128 != 0 {
			return resp
		}
	}
	q[2] |= 0x80
	q[3] = 0x82 // SERVFAIL
	return q
}

// systemd owns both loopback sockets, including while this service is idle.
func Serve(s config.Settings) error {
	if os.Getenv("LISTEN_FDS") != "2" {
		return fmt.Errorf("expected two systemd sockets")
	}
	var udp net.PacketConn
	var tcp net.Listener
	for _, fd := range []uintptr{3, 4} {
		f := os.NewFile(fd, "dns")
		if l, err := net.FileListener(f); err == nil {
			tcp = l
		} else {
			udp, err = net.FilePacketConn(f)
			if err != nil {
				return err
			}
		}
		f.Close()
	}
	if tcp == nil || udp == nil {
		return fmt.Errorf("expected UDP and TCP sockets")
	}
	defer tcp.Close()
	defer udp.Close()
	slots := make(chan struct{}, 64)
	errs := make(chan error, 2)
	go func() {
		for {
			buf := make([]byte, 4096)
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				errs <- err
				return
			}
			slots <- struct{}{}
			go func() {
				defer func() { <-slots }()
				if resp := answer(s, "udp4", buf[:n]); len(resp) > 0 {
					udp.WriteTo(resp, addr)
				}
			}()
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				errs <- err
				return
			}
			slots <- struct{}{}
			go func() {
				defer func() { <-slots }()
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(8 * time.Second))
				if b, err := readFrame(conn); err == nil {
					if resp := answer(s, "tcp4", b); len(resp) > 0 {
						conn.Write(framed(resp))
					}
				}
			}()
		}
	}()
	return <-errs
}
