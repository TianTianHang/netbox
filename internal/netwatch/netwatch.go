// Package netwatch discovers VPN/mesh interfaces and their routed CIDRs via Netlink.
//
// It watches interfaces matching configured prefixes (default: tailscale*, wg*, et* where
// "eth*" is explicitly excluded so the container uplink eth0 is never mistaken for EasyTier).
// Routes are read across ALL routing tables (e.g. Tailscale's policy table 52 as well as main),
// while default routes (0.0.0.0/0) and non-unicast route types are deliberately excluded.
package netwatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type InterfaceInfo struct {
	Name   string   `json:"name"`
	Index  int      `json:"index"`
	Up     bool     `json:"up"`
	Prefix string   `json:"prefix"`
	Addrs  []string `json:"addrs"`
	CIDRs  []string `json:"cidrs"`
	Tables []int    `json:"tables"`
}

type Snapshot struct {
	Interfaces []InterfaceInfo `json:"interfaces"`
	CIDRs      []string        `json:"cidrs"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

// rawLink and rawRoute are netlink-independent intermediate forms so BuildSnapshot
// can be unit tested without root privileges or kernel sockets.
type rawLink struct {
	Index int
	Name  string
	Up    bool
	Addrs []string // CIDR strings
}

type rawRoute struct {
	Table     int
	LinkIndex int
	Type      int
	Dst       string // CIDR string; empty means default 0.0.0.0/0
}

func DefaultPrefixes() []string {
	return []string{"tailscale", "wg", "et"}
}

// MatchPrefix returns the first matching prefix for ifName, or "" if not matched.
// Prefix "et" never matches "eth*" (container uplink eth0).
func MatchPrefix(ifName string, prefixes []string) string {
	for _, p := range prefixes {
		if p == "" || ifName == "lo" || ifName == "nb-tun" || ifName == "eth0" {
			continue
		}
		if !strings.HasPrefix(ifName, p) {
			continue
		}
		if p == "et" && strings.HasPrefix(ifName, "eth") {
			continue
		}
		return p
	}
	return ""
}

func normalizeCIDR(c string) (string, bool) {
	ip, ipnet, err := net.ParseCIDR(c)
	if err != nil || ip.To4() == nil {
		return "", false
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones < 8 {
		return "", false // reject default route / non-IPv4
	}
	ipnet.IP = ipnet.IP.Mask(ipnet.Mask)
	return ipnet.String(), true
}

// BuildSnapshot constructs a deterministic snapshot from raw links and routes.
func BuildSnapshot(prefixes []string, links []rawLink, routes []rawRoute, now time.Time) Snapshot {
	type acc struct {
		info  InterfaceInfo
		cidrs map[string]struct{}
		tabs  map[int]struct{}
	}
	byIdx := map[int]*acc{}
	for _, l := range links {
		p := MatchPrefix(l.Name, prefixes)
		if p == "" {
			continue
		}
		cidrs := map[string]struct{}{}
		for _, a := range l.Addrs {
			ip, ipnet, err := net.ParseCIDR(a)
			if err != nil || ip.To4() == nil {
				continue
			}
			ones, bits := ipnet.Mask.Size()
			// Skip /32 self addresses: peer routes on the link carry peer CIDRs.
			if bits == 32 && ones >= 8 && ones < 32 {
				ipnet.IP = ipnet.IP.Mask(ipnet.Mask)
				cidrs[ipnet.String()] = struct{}{}
			}
		}
		byIdx[l.Index] = &acc{
			info: InterfaceInfo{
				Name:   l.Name,
				Index:  l.Index,
				Up:     l.Up,
				Prefix: p,
				Addrs:  sortedStrings(l.Addrs),
			},
			cidrs: cidrs,
			tabs:  map[int]struct{}{},
		}
	}

	union := map[string]struct{}{}
	for _, r := range routes {
		a, ok := byIdx[r.LinkIndex]
		if !ok {
			continue
		}
		if r.Type != 0 && r.Type != unix.RTN_UNICAST {
			continue
		}
		c, ok := normalizeCIDR(r.Dst)
		if !ok {
			continue
		}
		a.cidrs[c] = struct{}{}
		a.tabs[r.Table] = struct{}{}
		union[c] = struct{}{}
	}

	out := Snapshot{
		Interfaces: make([]InterfaceInfo, 0, len(byIdx)),
		CIDRs:      setToSortedSlice(union),
		UpdatedAt:  now.UTC(),
	}
	indices := make([]int, 0, len(byIdx))
	for idx := range byIdx {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	for _, idx := range indices {
		a := byIdx[idx]
		for c := range a.cidrs {
			union[c] = struct{}{}
		}
		a.info.CIDRs = setToSortedSlice(a.cidrs)
		tabs := make([]int, 0, len(a.tabs))
		for t := range a.tabs {
			tabs = append(tabs, t)
		}
		sort.Ints(tabs)
		a.info.Tables = tabs
		out.Interfaces = append(out.Interfaces, a.info)
	}
	out.CIDRs = setToSortedSlice(union)
	return out
}

func sortedStrings(in []string) []string {
	seen := map[string]struct{}{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			seen[s] = struct{}{}
		}
	}
	return setToSortedSlice(seen)
}

func setToSortedSlice(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func signature(s Snapshot) string {
	// Ignore UpdatedAt so unchanged snapshots don't trigger reloads.
	c := s
	c.UpdatedAt = time.Time{}
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func dumpNetlink(h *netlink.Handle, prefixes []string) ([]rawLink, []rawRoute, error) {
	nlLinks, err := h.LinkList()
	if err != nil {
		return nil, nil, err
	}
	var links []rawLink
	for _, l := range nlLinks {
		attrs := l.Attrs()
		if attrs == nil || MatchPrefix(attrs.Name, prefixes) == "" {
			continue
		}
		var addrs []string
		if al, aerr := h.AddrList(l, netlink.FAMILY_V4); aerr == nil {
			for _, a := range al {
				if a.IPNet != nil {
					addrs = append(addrs, a.IPNet.String())
				}
			}
		}
		links = append(links, rawLink{
			Index: attrs.Index,
			Name:  attrs.Name,
			Up:    attrs.Flags&net.FlagUp != 0,
			Addrs: addrs,
		})
	}

	// RT_FILTER_TABLE with RT_TABLE_UNSPEC is required by vishvananda/netlink to include
	// non-main tables such as Tailscale's table 52.
	nlRoutes, err := h.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return links, nil, err
	}
	routes := make([]rawRoute, 0, len(nlRoutes))
	for _, r := range nlRoutes {
		dst := ""
		if r.Dst != nil {
			dst = r.Dst.String()
		}
		typ := r.Type
		if typ == 0 {
			typ = unix.RTN_UNICAST
		}
		routes = append(routes, rawRoute{
			Table:     r.Table,
			LinkIndex: r.LinkIndex,
			Type:      typ,
			Dst:       dst,
		})
	}
	return links, routes, nil
}

type Watcher struct {
	handle          *netlink.Handle
	prefixes        []string
	pollInterval    time.Duration
	onChange        func(Snapshot)
	netlinkDisabled bool // for tests

	scanMu sync.Mutex
	mu     sync.RWMutex
	snap   Snapshot
	sig    string
}

func NewWatcher(prefixes []string, pollInterval time.Duration, onChange func(Snapshot)) *Watcher {
	if len(prefixes) == 0 {
		prefixes = DefaultPrefixes()
	}
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}
	return &Watcher{
		prefixes:     append([]string(nil), prefixes...),
		pollInterval: pollInterval,
		onChange:     onChange,
	}
}

// NewOfflineWatcher is useful for unit tests of state/API wiring without Netlink sockets.
func NewOfflineWatcher(initial Snapshot) *Watcher {
	w := NewWatcher(nil, time.Hour, nil)
	w.netlinkDisabled = true
	w.snap = initial
	w.sig = signature(initial)
	return w
}

func (w *Watcher) Snapshot() Snapshot {
	w.mu.RLock()
	defer w.mu.RUnlock()
	b, _ := json.Marshal(w.snap)
	var cp Snapshot
	_ = json.Unmarshal(b, &cp)
	return cp
}

func (w *Watcher) ScanOnce(ctx context.Context) (bool, error) {
	w.scanMu.Lock()
	defer w.scanMu.Unlock()
	if w.netlinkDisabled {
		return false, nil
	}
	if w.handle == nil {
		h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
		if err != nil {
			return false, err
		}
		w.handle = h
	}
	links, routes, err := dumpNetlink(w.handle, w.prefixes)
	if err != nil {
		return false, err
	}
	next := BuildSnapshot(w.prefixes, links, routes, time.Now())
	sig := signature(next)

	w.mu.Lock()
	changed := sig != w.sig
	w.snap = next
	w.sig = sig
	w.mu.Unlock()

	if changed && w.onChange != nil {
		w.onChange(next)
	}
	return changed, nil
}

func (w *Watcher) Close() {
	w.scanMu.Lock()
	defer w.scanMu.Unlock()
	if w.handle != nil {
		w.handle.Close()
		w.handle = nil
	}
}

// Run performs an initial scan, then runs event-driven updates (link & route multicast
// subscriptions) plus periodic polling until ctx is cancelled.
func (w *Watcher) Run(ctx context.Context) {
	defer w.Close()
	if _, err := w.ScanOnce(ctx); err != nil {
		log.Printf("netwatch: initial scan error: %v", err)
	}

	doneNL := make(chan struct{})
	var closeOnce sync.Once
	stopNL := func() { closeOnce.Do(func() { close(doneNL) }) }
	defer stopNL()

	linkCh := make(chan netlink.LinkUpdate, 128)
	routeCh := make(chan netlink.RouteUpdate, 256)
	events := make(chan struct{}, 1)
	signalEvent := func() {
		select {
		case events <- struct{}{}:
		default:
		}
	}

	if !w.netlinkDisabled {
		go func() {
			if err := netlink.LinkSubscribe(linkCh, doneNL); err != nil && ctx.Err() == nil {
				log.Printf("netwatch: LinkSubscribe ended: %v (polling fallback active)", err)
			}
		}()
		go func() {
			if err := netlink.RouteSubscribe(routeCh, doneNL); err != nil && ctx.Err() == nil {
				log.Printf("netwatch: RouteSubscribe ended: %v (polling fallback active)", err)
			}
		}()
	}

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	var debounceTimer *time.Timer
	var debounceC <-chan time.Time
	triggerDebounce := func() {
		if debounceTimer == nil {
			debounceTimer = time.NewTimer(500 * time.Millisecond)
			debounceC = debounceTimer.C
		} else {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceTimer.Reset(500 * time.Millisecond)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-linkCh:
			signalEvent()
		case <-routeCh:
			signalEvent()
		case <-events:
			triggerDebounce()
		case <-ticker.C:
			if _, err := w.ScanOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("netwatch: poll scan error: %v", err)
			}
		case <-debounceC:
			debounceC = nil
			if _, err := w.ScanOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("netwatch: event scan error: %v", err)
			}
		}
	}
}
