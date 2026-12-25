// Package forward implements reverse port mappings inside the container:
// mesh/VPN peers connect to container's listenPort on any mesh interface and netboxd
// forwards the stream/datagrams to hostAddress:hostPort over the host veth (eth0).
// Doing this in userspace inside container avoids any NAT/hairpin/TPROXY kernel quirks
// and works identically for tailscale0, wg0 and et0.
package forward

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netbox/internal/config"
)

type Stats struct {
	Protocol   string `json:"protocol"`
	ListenPort int    `json:"listen_port"`
	HostPort   int    `json:"host_port"`
	Source     string `json:"source"` // "nixos" or "api"
	Active     int64  `json:"active"`
	Total      uint64 `json:"total"`
	LastError  string `json:"error,omitempty"`
}

type Manager struct {
	mu sync.Mutex

	hostAddr  string
	storePath string
	reserved  map[int]bool
	declared  []config.ForwardSpec
	custom    []config.ForwardSpec

	running map[string]*instance
	stopped bool
}

type instance struct {
	spec     config.ForwardSpec
	source   string
	hostAddr string
	ln       net.Listener   // non-nil for tcp
	pc       net.PacketConn // non-nil for udp

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	udpSess  map[string]*udpSession
	udpSweep chan struct{}
	stopOnce sync.Once
	stopCh   chan struct{}

	active  atomic.Int64
	total   atomic.Uint64
	lastErr atomic.Value // string
}

type udpSession struct {
	upstream *net.UDPConn
	addr     net.Addr
	lastSeen atomic.Int64 // unix nano
}

func NewManager(hostAddr, dataDir string, reservedPorts []int) *Manager {
	m, _ := NewConfigured(hostAddr, dataDir, reservedPorts, nil)
	return m
}

// Resolve conflicts before opening even the first socket on restart.
func NewConfigured(hostAddr, dataDir string, reservedPorts []int, declared []config.ForwardSpec) (*Manager, error) {
	if hostAddr == "" {
		hostAddr = "10.233.1.1"
	}
	m := &Manager{
		hostAddr:  hostAddr,
		storePath: filepath.Join(dataDir, "reverse-forwards.json"),
		reserved:  map[int]bool{},
		running:   map[string]*instance{},
	}
	for _, p := range reservedPorts {
		m.reserved[p] = true
	}
	m.loadCustom()
	return m, m.ApplyDeclared(declared)
}

func keyOf(protocol string, listenPort int) string {
	return strings.ToLower(protocol) + "/" + strconv.Itoa(listenPort)
}

func validateSpec(s config.ForwardSpec) error {
	p := strings.ToLower(strings.TrimSpace(s.Protocol))
	if p != "tcp" && p != "udp" {
		return fmt.Errorf("protocol must be 'tcp' or 'udp', got %q", s.Protocol)
	}
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		return fmt.Errorf("listen_port %d out of range 1..65535", s.ListenPort)
	}
	if s.HostPort < 1 || s.HostPort > 65535 {
		return fmt.Errorf("host_port %d out of range 1..65535", s.HostPort)
	}
	return nil
}

func (m *Manager) loadCustom() {
	b, err := os.ReadFile(m.storePath)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		log.Printf("forward: read %s failed: %v", m.storePath, err)
		return
	}
	var list []config.ForwardSpec
	if err := json.Unmarshal(b, &list); err != nil {
		log.Printf("forward: parse %s failed: %v", m.storePath, err)
		return
	}
	for _, s := range list {
		s.Protocol = strings.ToLower(strings.TrimSpace(s.Protocol))
		if err := validateSpec(s); err == nil && !m.reserved[s.ListenPort] {
			m.custom = append(m.custom, s)
		}
	}
}

func (m *Manager) saveCustomLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.storePath), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m.custom, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.storePath + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.storePath)
}

func sameSpec(a, b config.ForwardSpec) bool {
	return strings.EqualFold(a.Protocol, b.Protocol) && a.ListenPort == b.ListenPort && a.HostPort == b.HostPort
}

// ApplyDeclared sets the declarative (NixOS) forwards and reconciles running listeners.
func (m *Manager) ApplyDeclared(declared []config.ForwardSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	specs := append([]config.ForwardSpec(nil), declared...)
	seen := map[string]bool{}
	for i := range specs {
		s := &specs[i]
		s.Protocol = strings.ToLower(strings.TrimSpace(s.Protocol))
		if err := validateSpec(*s); err != nil {
			return err
		}
		k := keyOf(s.Protocol, s.ListenPort)
		if m.reserved[s.ListenPort] || seen[k] {
			return fmt.Errorf("reserved or duplicate declarative listener %s", k)
		}
		seen[k] = true
	}
	m.declared = specs
	m.reconcileLocked()
	return nil
}

// List returns live status of all desired forwards (including any bind errors).
func (m *Manager) List() []Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Stats, 0, len(m.running))
	for _, r := range m.running {
		errStr := ""
		if v := r.lastErr.Load(); v != nil {
			errStr, _ = v.(string)
		}
		proto := strings.ToUpper(r.spec.Protocol)
		out = append(out, Stats{
			Protocol:   proto,
			ListenPort: r.spec.ListenPort,
			HostPort:   r.spec.HostPort,
			Source:     r.source,
			Active:     r.active.Load(),
			Total:      r.total.Load(),
			LastError:  errStr,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].ListenPort < out[j].ListenPort
	})
	return out
}

// Add adds (or updates) a runtime forward and persists it in dataDir/reverse-forwards.json.
func (m *Manager) Add(s config.ForwardSpec) error {
	s.Protocol = strings.ToLower(strings.TrimSpace(s.Protocol))
	if err := validateSpec(s); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return errors.New("forward manager is stopped")
	}
	if m.reserved[s.ListenPort] {
		return fmt.Errorf("listen_port %d is reserved by net-box (management/proxy/dns port)", s.ListenPort)
	}
	for _, d := range m.declared {
		if d.ListenPort == s.ListenPort && strings.EqualFold(d.Protocol, s.Protocol) {
			return fmt.Errorf("%s listen_port %d is already declared declaratively via NixOS (services.net-box.reverseForwards); change it in Nix configuration instead", strings.ToUpper(s.Protocol), s.ListenPort)
		}
	}
	for i, c := range m.custom {
		if c.ListenPort == s.ListenPort && strings.EqualFold(c.Protocol, s.Protocol) {
			old := m.custom[i]
			m.custom[i] = s
			if err := m.saveCustomLocked(); err != nil {
				m.custom[i] = old
				return err
			}
			m.reconcileLocked()
			return nil
		}
	}
	m.custom = append(m.custom, s)
	if err := m.saveCustomLocked(); err != nil {
		m.custom = m.custom[:len(m.custom)-1]
		return err
	}
	m.reconcileLocked()
	return nil
}

// Remove deletes a runtime-added forward. Declarative forwards cannot be removed via API.
func (m *Manager) Remove(protocol string, listenPort int) (bool, error) {
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.declared {
		if d.ListenPort == listenPort && strings.EqualFold(d.Protocol, protocol) {
			return false, errors.New("forward is declared via NixOS configuration and cannot be removed via API")
		}
	}
	found := false
	kept := make([]config.ForwardSpec, 0, len(m.custom))
	for _, c := range m.custom {
		if c.ListenPort == listenPort && strings.EqualFold(c.Protocol, protocol) {
			found = true
			continue
		}
		kept = append(kept, c)
	}
	if !found {
		return false, nil
	}
	old := m.custom
	m.custom = kept
	if err := m.saveCustomLocked(); err != nil {
		m.custom = old
		return false, err
	}
	m.reconcileLocked()
	return true, nil
}

func (m *Manager) desiredLocked() map[string]struct {
	spec   config.ForwardSpec
	source string
} {
	out := map[string]struct {
		spec   config.ForwardSpec
		source string
	}{}
	for _, s := range m.declared {
		s.Protocol = strings.ToLower(s.Protocol)
		out[keyOf(s.Protocol, s.ListenPort)] = struct {
			spec   config.ForwardSpec
			source string
		}{s, "nixos"}
	}
	for _, s := range m.custom {
		if _, declared := out[keyOf(s.Protocol, s.ListenPort)]; declared {
			log.Printf("forward: paused saved %s/%d due to NixOS declaration", s.Protocol, s.ListenPort)
			continue
		}
		s.Protocol = strings.ToLower(s.Protocol)
		out[keyOf(s.Protocol, s.ListenPort)] = struct {
			spec   config.ForwardSpec
			source string
		}{s, "api"}
	}
	return out
}

func (m *Manager) reconcileLocked() {
	if m.stopped {
		return
	}
	desired := m.desiredLocked()
	for k, r := range m.running {
		d, ok := desired[k]
		if !ok || !sameSpec(r.spec, d.spec) || r.source != d.source {
			r.stop()
			delete(m.running, k)
		}
	}
	for k, d := range desired {
		if _, ok := m.running[k]; ok {
			continue
		}
		r := newInstance(d.spec, d.source, m.hostAddr)
		m.running[k] = r
		r.start() // binds synchronously so bind errors are visible immediately in Stats
	}
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	m.stopped = true
	for k, r := range m.running {
		r.stop()
		delete(m.running, k)
	}
}

// --- Instance runtime ---

func newInstance(spec config.ForwardSpec, source, hostAddr string) *instance {
	return &instance{
		spec:     spec,
		source:   source,
		hostAddr: hostAddr,
		stopCh:   make(chan struct{}),
		conns:    map[net.Conn]struct{}{},
		udpSess:  map[string]*udpSession{},
	}
}

func (r *instance) start() {
	if r.spec.Protocol == "tcp" {
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", r.spec.ListenPort))
		if err != nil {
			r.lastErr.Store(err.Error())
			log.Printf("forward: listen tcp :%d failed: %v", r.spec.ListenPort, err)
			return
		}
		r.ln = ln
		log.Printf("forward: tcp 0.0.0.0:%d -> %s:%d active", r.spec.ListenPort, r.hostAddr, r.spec.HostPort)
		go r.acceptTCP()
	} else {
		pc, err := net.ListenPacket("udp", fmt.Sprintf("0.0.0.0:%d", r.spec.ListenPort))
		if err != nil {
			r.lastErr.Store(err.Error())
			log.Printf("forward: listen udp :%d failed: %v", r.spec.ListenPort, err)
			return
		}
		r.pc = pc
		r.udpSweep = make(chan struct{})
		log.Printf("forward: udp 0.0.0.0:%d -> %s:%d active", r.spec.ListenPort, r.hostAddr, r.spec.HostPort)
		go r.serveUDP()
		go r.sweepUDP()
	}
}

func (r *instance) stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
		if r.ln != nil {
			_ = r.ln.Close()
		}
		if r.pc != nil {
			_ = r.pc.Close()
		}
		if r.udpSweep != nil {
			close(r.udpSweep)
		}
		r.mu.Lock()
		for c := range r.conns {
			_ = c.Close()
		}
		r.conns = map[net.Conn]struct{}{}
		for k, s := range r.udpSess {
			_ = s.upstream.Close()
			delete(r.udpSess, k)
		}
		r.mu.Unlock()
	})
}

func (r *instance) acceptTCP() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			select {
			case <-r.stopCh:
				return
			default:
			}
			r.lastErr.Store(err.Error())
			time.Sleep(200 * time.Millisecond)
			continue
		}
		r.total.Add(1)
		r.active.Add(1)
		r.mu.Lock()
		r.conns[c] = struct{}{}
		r.mu.Unlock()
		go r.handleTCP(c)
	}
}

func (r *instance) handleTCP(client net.Conn) {
	defer func() {
		_ = client.Close()
		r.mu.Lock()
		delete(r.conns, client)
		r.mu.Unlock()
		r.active.Add(-1)
	}()

	target := net.JoinHostPort(r.hostAddr, strconv.Itoa(r.spec.HostPort))
	upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		r.lastErr.Store(err.Error())
		return
	}
	defer upstream.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (r *instance) serveUDP() {
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := r.pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-r.stopCh:
				return
			default:
			}
			r.lastErr.Store(err.Error())
			continue
		}
		key := clientAddr.String()
		r.mu.Lock()
		sess := r.udpSess[key]
		if sess == nil {
			if len(r.udpSess) >= 4096 {
				r.mu.Unlock()
				continue
			}
			hostUDP, err := net.ResolveUDPAddr("udp", net.JoinHostPort(r.hostAddr, strconv.Itoa(r.spec.HostPort)))
			if err != nil {
				r.mu.Unlock()
				continue
			}
			up, err := net.DialUDP("udp", nil, hostUDP)
			if err != nil {
				r.mu.Unlock()
				r.lastErr.Store(err.Error())
				continue
			}
			sess = &udpSession{upstream: up, addr: clientAddr}
			sess.lastSeen.Store(time.Now().UnixNano())
			r.udpSess[key] = sess
			r.total.Add(1)
			r.active.Add(1)
			go r.readUDPReply(key, sess)
		}
		sess.lastSeen.Store(time.Now().UnixNano())
		r.mu.Unlock()
		_, _ = sess.upstream.Write(buf[:n])
	}
}

func (r *instance) readUDPReply(key string, sess *udpSession) {
	buf := make([]byte, 65535)
	for {
		n, err := sess.upstream.Read(buf)
		if err != nil {
			r.removeSession(key, sess)
			return
		}
		select {
		case <-r.stopCh:
			return
		default:
		}
		if r.pc != nil {
			_, _ = r.pc.WriteTo(buf[:n], sess.addr)
		}
	}
}

func (r *instance) removeSession(key string, sess *udpSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.udpSess[key]; ok && cur == sess {
		delete(r.udpSess, key)
		r.active.Add(-1)
		_ = sess.upstream.Close()
	}
}

func (r *instance) sweepUDP() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-r.udpSweep:
			return
		case <-t.C:
			cutoff := time.Now().Add(-90 * time.Second).UnixNano()
			type kv struct {
				k string
				s *udpSession
			}
			var stale []kv
			r.mu.Lock()
			for k, s := range r.udpSess {
				if s.lastSeen.Load() < cutoff {
					stale = append(stale, kv{k, s})
				}
			}
			r.mu.Unlock()
			for _, x := range stale {
				r.removeSession(x.k, x.s)
			}
		}
	}
}
