package web

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"

	"netbox/internal/config"
)

// Local access is restricted to the host end of the veth (or standalone
// loopback). Never infer a client's address from proxy headers.
func Local(next http.Handler, host, listen string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || peer != host || r.Host != listen && !(strings.HasSuffix(listen, ":80") && r.Host == strings.TrimSuffix(listen, ":80")) {
			http.Error(w, "host management only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func Remote(next http.Handler, c config.RemoteManagement) (http.Handler, error) {
	if c.CertFile == "" || c.KeyFile == "" || len(c.Allowed) == 0 || c.Port < 1 || c.Port > 65535 {
		return nil, fmt.Errorf("remote management requires TLS, a port and an IPv4 allowlist")
	}
	b, err := os.ReadFile(c.PasswordFile)
	if err != nil {
		return nil, err
	}
	secret := []byte(strings.TrimSpace(string(b)))
	if len(secret) < 16 {
		return nil, fmt.Errorf("remote password must contain at least 16 bytes")
	}
	var allowed []netip.Prefix
	for _, s := range c.Allowed {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
			return nil, fmt.Errorf("invalid management network %q", s)
		}
		allowed = append(allowed, p)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		ok := false
		for _, p := range allowed {
			ok = ok || p.Contains(peer.Addr().Unmap())
		}
		if err != nil || !ok || r.TLS == nil {
			http.Error(w, "forbidden", 403)
			return
		}
		user, pass, found := r.BasicAuth()
		if !found || user != "admin" || subtle.ConstantTimeCompare([]byte(pass), secret) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="net-box"`)
			http.Error(w, "unauthorized", 401)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}

func protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "GET" && r.Method != "HEAD" {
			origin := r.Header.Get("Origin")
			scheme := "http://"
			if r.TLS != nil {
				scheme = "https://"
			}
			if r.Header.Get("X-Net-Box") != "1" || (origin != "" && origin != scheme+r.Host) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				http.Error(w, "invalid request origin or missing X-Net-Box header", 403)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
