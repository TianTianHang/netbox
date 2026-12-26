// Package plane manages IPv4 policy routing in the current network namespace.
// Host and container use separate state directories and independent leases.
package plane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const protocol = 197

type Path struct {
	Device  string
	Gateway string
}
type Lease struct {
	ID    int
	Index int
	Path  Path
}
type Kernel struct {
	Owner         string
	Leases        map[string]Lease
	Retired       []Lease
	Digest        string
	LiveDigest    string
	LocalOverlaps []string `json:",omitempty"`

	dir, nft, table string
	rules           []nl.Rule
	routes          []nl.Route
}

func load(path string, v any) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func save(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil && string(old) == string(b) {
		return nil
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*")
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
	return os.Rename(f.Name(), path)
}

func openKernel(dir, nft, table string) (*Kernel, error) {
	k := &Kernel{dir: dir, nft: nft, table: table, Leases: map[string]Lease{}}
	if err := load(filepath.Join(dir, "leases.json"), k); err != nil {
		return nil, err
	}
	if k.Owner == "" {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		k.Owner = "netbox-" + hex.EncodeToString(nonce)
	}
	var err error
	k.rules, err = nl.RuleList(nl.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	k.routes, err = nl.RouteListFiltered(nl.FAMILY_V4, &nl.Route{}, nl.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}
	return k, nil
}

func (k *Kernel) persist() error { return save(filepath.Join(k.dir, "leases.json"), k) }

func (l Lease) rule() *nl.Rule {
	r := nl.NewRule()
	r.Family = nl.FAMILY_V4
	r.Table = l.ID
	r.Priority = l.ID
	r.Mark = uint32(l.ID)
	r.Protocol = protocol
	return r
}
func (l Lease) route() *nl.Route {
	r := &nl.Route{Family: nl.FAMILY_V4, Table: l.ID, LinkIndex: l.Index, Protocol: protocol, Scope: nl.SCOPE_LINK, Type: unix.RTN_UNICAST, Dst: &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}
	if l.Path.Gateway != "" {
		r.Gw = net.ParseIP(l.Path.Gateway).To4()
		r.Scope = nl.SCOPE_UNIVERSE
		r.Flags = unix.RTNH_F_ONLINK
	}
	return r
}

func (l Lease) ownsRule(r nl.Rule) bool {
	return r.Table == l.ID && r.Mark == uint32(l.ID) && r.Protocol == protocol && r.Priority == l.ID && (r.Mask == nil || *r.Mask == 0xffffffff) && !r.Invert && r.Src == nil && r.Dst == nil && r.IifName == "" && r.OifName == "" && r.UIDRange == nil && r.Dport == nil && r.Sport == nil && r.IPProto == 0 && r.Tos == 0
}
func (l Lease) ownsRoute(r nl.Route) bool {
	return r.Table == l.ID && r.Protocol == protocol && r.LinkIndex == l.Index && r.Gw.Equal(l.route().Gw) && (r.Dst == nil || r.Dst.String() == "0.0.0.0/0") && r.Type == unix.RTN_UNICAST && r.Priority == 0 && r.Scope == l.route().Scope
}

// A masked selector can collide even when its numeric fwmark differs.
func (k *Kernel) inspect(l Lease, known bool) (rule, route, conflict bool) {
	for _, r := range k.rules {
		if known && l.ownsRule(r) && !rule {
			rule = true
			continue
		}
		mask := uint32(0xffffffff)
		if r.Mask != nil {
			mask = *r.Mask
		}
		if r.Priority == l.ID || r.Table == l.ID || ((r.Mark != 0 || r.Mask != nil) && (r.Mark&mask) == (uint32(l.ID)&mask)) {
			conflict = true
		}
	}
	for _, r := range k.routes {
		if known && l.ownsRoute(r) && !route {
			route = true
			continue
		}
		if r.Table == l.ID {
			conflict = true
		}
	}
	return
}

func (k *Kernel) allocate() (int, error) {
	used := map[int]bool{}
	for _, l := range k.Leases {
		used[l.ID] = true
	}
	for _, l := range k.Retired {
		used[l.ID] = true
	}
	for id := 1000; id < 5000; id++ {
		if used[id] {
			continue
		}
		if _, _, conflict := k.inspect(Lease{ID: id}, false); !conflict {
			return id, nil
		}
	}
	return 0, errors.New("no free IPv4 table, rule priority and mark")
}

func (k *Kernel) ensure(key string, p Path) (int, error) {
	link, err := net.InterfaceByName(p.Device)
	if err != nil {
		return 0, err
	}
	l, known := k.Leases[key]
	rule, route, conflict := k.inspect(l, known)
	if !known || conflict || l.Path != p || l.Index != link.Index {
		id, err := k.allocate()
		if err != nil {
			return 0, err
		}
		if known {
			k.Retired = append(k.Retired, l)
		}
		l = Lease{id, link.Index, p}
		k.Leases[key] = l
		// Journal intent before creating either resource. Never replace foreign routes.
		if err = k.persist(); err != nil {
			return 0, err
		}
		rule = false
		route = false
	}
	if !route {
		if err = nl.RouteAdd(l.route()); err != nil {
			return 0, err
		}
	}
	if !rule {
		if err = nl.RuleAdd(l.rule()); err != nil {
			return 0, err
		}
	}
	return l.ID, nil
}

func (k *Kernel) remove(l Lease) error {
	rule, route, _ := k.inspect(l, true)
	if rule {
		if err := nl.RuleDel(l.rule()); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	if route {
		if err := nl.RouteDel(l.route()); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
	}
	return nil
}

func (k *Kernel) nftCmd(ctx context.Context, script string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, k.nft, args...)
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nft %v: %w: %.512s", args, err, out)
	}
	return string(out), nil
}

// Use the kernel's normalized, numeric rendering. Stateless output
// excludes packet/byte counters so traffic does not trigger a rebuild.
func (k *Kernel) liveDigest(ctx context.Context) (string, error) {
	out, err := k.nftCmd(ctx, "", "-s", "-n", "list", "table", "inet", k.table)
	if err != nil {
		return "", err
	}
	if !strings.Contains(out, `comment "`+k.Owner+`"`) {
		return "", fmt.Errorf("refusing to modify unowned table inet %s", k.table)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(out))), nil
}

// Commit the entire nft table as one transaction, then retire the previous
// paths. A failed batch leaves the previous selectors in force.
func (k *Kernel) commit(ctx context.Context, body string, used map[string]bool) error {
	tables, err := k.nftCmd(ctx, "", "list", "tables")
	if err != nil {
		return err
	}
	name := "table inet " + k.table
	exists := strings.Contains("\n"+tables+"\n", "\n"+name+"\n")
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	batch := ""
	live := ""
	if exists {
		live, err = k.liveDigest(ctx)
		if err != nil {
			return err
		}
		batch = "delete " + name + "\n"
	}
	if !exists || digest != k.Digest || live != k.LiveDigest || body == "" {
		if body != "" {
			if err = k.persist(); err != nil {
				return err
			}
			batch += fmt.Sprintf("create %s { comment %q; }\n%s {\n%s\n}\n", name, k.Owner, name, body)
		}
		if batch != "" {
			if _, err = k.nftCmd(ctx, batch, "-f", "-"); err != nil {
				return err
			}
		}
		k.LiveDigest = ""
		if body != "" {
			k.LiveDigest, err = k.liveDigest(ctx)
			if err != nil {
				return err
			}
		}
		k.Digest = digest
	}
	for key, l := range k.Leases {
		if !used[key] {
			k.Retired = append(k.Retired, l)
			delete(k.Leases, key)
		}
	}
	for _, l := range k.Retired {
		if err = k.remove(l); err != nil {
			return err
		}
	}
	k.Retired = nil
	return k.persist()
}
