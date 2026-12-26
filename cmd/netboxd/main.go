package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"netbox/internal/config"
	"netbox/internal/debounce"
	"netbox/internal/forward"
	"netbox/internal/netwatch"
	"netbox/internal/plane"
	"netbox/internal/singbox"
	"netbox/internal/vpn"
	"netbox/internal/web"
)

var version = "0.4.1-dev"

func main() {
	listen := flag.String("listen", "", "HTTP listen address (default 127.0.0.1:<management_port from config>)")
	configPath := flag.String("config", "/etc/net-box/netboxd.json", "JSON settings file rendered by NixOS module (optional)")
	dataDir := flag.String("data-dir", "/var/lib/net-box", "persistent data directory (mounted from host)")
	proxyPort := flag.Int("proxy-port", 7895, "sing-box tproxy/mixed listener port inside the container")
	singBoxBin := flag.String("sing-box-bin", "", "override sing-box binary path")
	bootstrap := flag.Bool("render-bootstrap", false, "print static sing-box configuration without reading runtime files")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("netboxd", version)
		return
	}

	explicit := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	s := config.DefaultSettings()
	loadedConfig := false
	if *configPath != "" {
		if cs, err := config.Load(*configPath); err == nil {
			s = cs
			loadedConfig = true
		} else if !*bootstrap && !explicit["config"] && errors.Is(err, os.ErrNotExist) {
			log.Printf("netboxd: no settings file at %s; using defaults", *configPath)
		} else {
			log.Fatalf("netboxd: invalid config: %v", err)
		}
	}
	if !loadedConfig || explicit["data-dir"] {
		s.DataDir = *dataDir
		if !loadedConfig {
			s.SingBoxDir = filepath.Join(s.DataDir, "sing-box")
			s.SingBoxConfig = filepath.Join(s.SingBoxDir, "config.json")
		}
	}
	if !loadedConfig || explicit["proxy-port"] {
		s.ProxyPort = *proxyPort
	}
	if *singBoxBin != "" {
		s.SingBoxBin = *singBoxBin
	}
	s.Normalize()

	listenAddr := strings.TrimSpace(*listen)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:" + strconv.Itoa(s.ManagementPort)
	}

	if *bootstrap {
		if !loadedConfig {
			log.Fatal("-render-bootstrap requires a settings file")
		}
		// No adapters are started. Only their declarative hints are available.
		input := renderInput(s, nil, vpn.NewManager(s).Contributions(context.Background()))
		b, err := singbox.RenderBootstrap(input)
		if err != nil {
			log.Fatal(err)
		}
		if _, err = os.Stdout.Write(b); err != nil {
			log.Fatal(err)
		}
		return
	}

	if err := bootstrapDirs(s); err != nil {
		log.Fatalf("create data dirs: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	trigger := make(chan string, 16)
	var retryMu sync.Mutex
	var retryTimer *time.Timer
	scheduleTrigger := func(reason string, after time.Duration) {
		if after <= 0 {
			select {
			case trigger <- reason:
			default:
			}
			return
		}
		retryMu.Lock()
		if retryTimer != nil {
			retryTimer.Stop()
		}
		retryTimer = time.AfterFunc(after, func() {
			select {
			case trigger <- reason:
			default:
			}
		})
		retryMu.Unlock()
	}
	defer func() {
		retryMu.Lock()
		if retryTimer != nil {
			retryTimer.Stop()
		}
		retryMu.Unlock()
	}()

	sbMgr := singbox.NewManager(s.SingBoxBin, s.SingBoxDir, s.SingBoxConfig, s.SystemctlBin, s.ProxyPort)
	vpnMgr := vpn.NewManager(s)
	if err := vpnMgr.LoadIntent(); err != nil {
		log.Fatal(err)
	}
	reserved := []int{s.ProxyPort, s.DNSPort, s.ManagementPort}
	if s.Remote.Enable {
		reserved = append(reserved, s.Remote.Port)
	}
	fwdMgr, err := forward.NewConfigured(s.HostAddress, s.DataDir, reserved, s.ReverseForwards)
	if err != nil {
		log.Fatal(err)
	}
	defer fwdMgr.Close()

	prefixes := append([]string{}, netwatch.DefaultPrefixes()...)
	for name, ex := range s.VPN.Extra {
		if !ex.Enable {
			continue
		}
		if len(ex.InterfacePrefixes) > 0 {
			prefixes = append(prefixes, ex.InterfacePrefixes...)
		} else if name != "" {
			prefixes = append(prefixes, name)
		}
	}
	prefixes = append(prefixes, s.WatchPrefixes...)
	prefixes = append(prefixes, s.VPN.WireGuard.InterfaceName, s.VPN.EasyTier.DevName)

	watcher := netwatch.NewWatcher(prefixes, time.Duration(s.PollIntervalSec)*time.Second, func(_ netwatch.Snapshot) {
		scheduleTrigger("netwatch-change", 0)
	})

	guard := singbox.NewInnerGuard(s.SystemctlBin, s.IPBin, s.NftBin, s.TransparentMode)
	go guard.Run(ctx)

	var reconcileMu sync.Mutex
	doReconcile := func(c context.Context) (singbox.Result, error) {
		reconcileMu.Lock()
		defer reconcileMu.Unlock()
		if _, err := watcher.ScanOnce(c); err != nil {
			log.Printf("netwatch: scan before reconcile failed (using last snapshot): %v", err)
		}
		input := renderInput(s, watcher.Snapshot().CIDRs, vpnMgr.Contributions(c))
		res, err := sbMgr.Apply(c, input)
		if err != nil {
			log.Printf("singbox: apply failed (previous running config kept): %v", err)
		}
		if res.NeedRetry {
			scheduleTrigger("reload-retry", 1*time.Second)
		}
		if res.Reloaded {
			guard.Kick()
		}
		return res, err
	}

	// Debounced reconcile loop driven by netwatch events and manual triggers.
	debWait := time.Duration(s.DebounceMS) * time.Millisecond
	if debWait <= 0 {
		debWait = 600 * time.Millisecond
	}
	go debounce.RunLoop(ctx, debWait, trigger, func(cctx context.Context) {
		res, _ := doReconcile(cctx)
		if res.Changed {
			log.Printf("singbox: reconciled config changed=%v reloaded=%v hash=%.12s", res.Changed, res.Reloaded, res.Hash)
		}
	})

	// Initial scan & render before starting VPN daemons so base settings apply immediately.
	scheduleTrigger("startup", 0)
	go watcher.Run(ctx)

	if err := vpnMgr.StartAll(ctx); err != nil {
		log.Printf("vpn: some adapters reported start errors (will keep retrying where applicable): %v", err)
	}

	var report func() plane.Report
	if s.Routing.Enabled {
		ctrl := plane.New(s, watcher, vpnMgr)
		report = ctrl.Report
		go ctrl.Run(ctx)
	}
	webSrv := web.NewServer(web.Dependencies{
		Plane:     report,
		Version:   version,
		Settings:  s,
		SingBox:   sbMgr,
		Networks:  watcher,
		VPN:       vpnMgr,
		Forwards:  fwdMgr,
		Reconcile: doReconcile,
	})

	addr, _, err := net.SplitHostPort(listenAddr)
	peer := s.HostAddress
	if addr == "127.0.0.1" {
		peer = addr
	} else if err != nil || addr != s.LocalAddress || net.ParseIP(addr).To4() == nil || addr == "0.0.0.0" {
		log.Fatal("local management must bind to loopback or local_address")
	}
	handler := webSrv.Handler()
	if s.Remote.Enable {
		h, err := web.Remote(handler, s.Remote)
		if err != nil {
			log.Fatal(err)
		}
		remote := &http.Server{Addr: "0.0.0.0:" + strconv.Itoa(s.Remote.Port), Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		defer remote.Close()
		go func() {
			if err := remote.ListenAndServeTLS(s.Remote.CertFile, s.Remote.KeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("remote management unavailable: %v", err)
			}
		}()
	}
	srv := &http.Server{
		Addr:        listenAddr,
		Handler:     web.Local(handler, peer, listenAddr),
		ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		fwdMgr.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		vpnMgr.StopAll(shutCtx)
		_ = srv.Shutdown(shutCtx)
	}()

	log.Printf("netboxd %s listening on http://%s (mode=%s, proxy_port=%d, singbox_dir=%s)",
		version, listenAddr, s.TransparentMode, s.ProxyPort, s.SingBoxDir)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		stop()
		log.Fatalf("http server: %v", err)
	}
	// Give background cleanup a moment to finish terminating child VPN daemons.
	time.Sleep(300 * time.Millisecond)
}

// Keep DNS group priority identical before and after netboxd starts.
func renderInput(s config.Settings, cidrs []string, hints []vpn.Contribution) singbox.RenderInput {
	input := singbox.RenderInput{Settings: s, PrivateGroups: []singbox.PrivateGroup{
		{Domains: s.Routing.LocalDomains, Servers: s.Routing.LocalDNS},
		{Domains: s.PrivateDomains, Servers: s.PrivateDNSServers},
	}}
	if !s.Routing.Enabled {
		input.DirectCIDRs = append([]string(nil), cidrs...)
	}
	for _, hint := range hints {
		if !s.Routing.Enabled {
			input.DirectCIDRs = append(input.DirectCIDRs, hint.CIDRs...)
		}
		if len(hint.PrivateDomains) > 0 {
			input.PrivateGroups = append(input.PrivateGroups, singbox.PrivateGroup{Domains: hint.PrivateDomains, Servers: hint.PrivateDNS})
		}
	}
	return input
}

func bootstrapDirs(s config.Settings) error {
	for _, dir := range []string{
		filepath.Join(s.DataDir, "sing-box"),
		filepath.Join(s.DataDir, "wireguard"),
		filepath.Join(s.DataDir, "tailscale"),
		filepath.Join(s.DataDir, "secrets"),
	} {
		mode := os.FileMode(0o700)
		if filepath.Base(dir) == "sing-box" {
			mode = 0o750
		}
		if err := os.MkdirAll(dir, mode); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(s.RunDir, 0o755); err != nil {
		return err
	}
	return nil
}
