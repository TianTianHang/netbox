// netbox-plane is a short-lived, host-only reconciler. No VPN daemon or
// sing-box configuration ever runs in the host namespace.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"netbox/internal/dnsguard"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"netbox/internal/config"
	"netbox/internal/plane"
)

func main() {
	guard := flag.Bool("dns-guard", false, "filter DNS during container outages")
	preview := flag.Bool("render", false, "print a sample host ruleset without modifying the network")
	path := flag.String("config", "", "host settings")
	ready := flag.Bool("ready", false, "sing-box interception ready")
	proxy := flag.Bool("proxy", false, "enable internet interception")
	clear := flag.Bool("clear", false, "remove owned resources on module shutdown")
	flag.Parse()
	s, err := config.Load(*path)
	if err != nil {
		log.Fatal(err)
	}
	if *guard {
		log.Fatal(dnsguard.Serve(s))
	}
	if s.Routing.GuardPort != 0 {
		// Only redirect when systemd holds the port. A port conflict must
		// never send private requests to an unrelated process.
		if u, e := user.Lookup("net-box-guard"); e == nil && exec.Command(s.SystemctlBin, "is-active", "--quiet", "net-box-dns-guard.socket").Run() == nil {
			s.Routing.GuardUID, _ = strconv.Atoi(u.Uid)
		}
	}
	if *preview {
		fmt.Print(plane.PreviewHost(s))
		return
	}
	dir := "/var/lib/net-box-host"
	if err = os.MkdirAll(dir, 0700); err != nil {
		log.Fatal(err)
	}
	lock, err := os.OpenFile(dir+"/lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err = os.Stat("/run/net-box/redirect-disabled"); err == nil {
		*proxy = false
	}
	if err = plane.Host(ctx, s, dir, *proxy, *ready, *clear); err != nil {
		log.Fatal(err)
	}
}
