// netbox-plane is a short-lived, host-only reconciler. No VPN daemon or
// sing-box configuration ever runs in the host namespace.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"netbox/internal/config"
	"netbox/internal/plane"
)

func main() {
	path := flag.String("config", "", "host settings")
	ready := flag.Bool("ready", false, "sing-box interception ready")
	proxy := flag.Bool("proxy", false, "enable internet interception")
	clear := flag.Bool("clear", false, "remove owned resources on module shutdown")
	flag.Parse()
	s, err := config.Load(*path)
	if err != nil {
		log.Fatal(err)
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
