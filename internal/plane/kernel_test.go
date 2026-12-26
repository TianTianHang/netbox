package plane

import (
	"context"
	nl "github.com/vishvananda/netlink"
	"os"
	"path/filepath"
	"testing"
)

func TestAllocateAndOwn(t *testing.T) {
	mask := uint32(0xfffffffe)
	k := Kernel{rules: []nl.Rule{{Priority: 1000}, {Mark: 1002, Mask: &mask}, {Table: 1004}}, routes: []nl.Route{{Table: 1001}}}
	if id, err := k.allocate(); err != nil || id != 1005 {
		t.Fatal(id, err)
	}
	l := Lease{ID: 1005, Index: 7, Path: Path{Device: "wg0"}}
	k.rules = append(k.rules, *l.rule())
	k.routes = append(k.routes, *l.route())
	if r, d, c := k.inspect(l, true); !r || !d || c {
		t.Fatal(r, d, c)
	}
	if _, _, c := k.inspect(l, false); !c {
		t.Fatal("adopted unknown resource")
	}
	k.rules[len(k.rules)-1].Protocol = 4
	if r, _, c := k.inspect(l, true); r || !c {
		t.Fatal("foreign rule considered owned")
	}
}
func TestUnknownTableUntouched(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "nft")
	if err := os.WriteFile(f, []byte("#!/bin/sh\ncase \"$1\" in list|-s) echo 'table inet nb';; *) touch "+d+"/changed;; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	k := Kernel{dir: d, nft: f, table: "nb", Owner: "other"}
	if err := k.commit(context.Background(), "", nil); err == nil {
		t.Fatal("deleted foreign table")
	}
	if _, err := os.Stat(d + "/changed"); !os.IsNotExist(err) {
		t.Fatal("unexpected nft write")
	}
}
