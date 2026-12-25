// Package web provides netboxd's HTTP API and serves the embedded Web console.
package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netbox/internal/config"
	"netbox/internal/forward"
	"netbox/internal/netwatch"
	"netbox/internal/plane"
	"netbox/internal/singbox"
	"netbox/internal/vpn"
	webassets "netbox/web"
)

type NetworksProvider interface {
	Snapshot() netwatch.Snapshot
}

type VPNProvider interface {
	Statuses(ctx context.Context) []vpn.Status
}

type Dependencies struct {
	Plane     func() plane.Report
	Version   string
	Settings  config.Settings
	SingBox   *singbox.Manager
	Networks  NetworksProvider
	VPN       VPNProvider
	Forwards  *forward.Manager
	Reconcile func(ctx context.Context) (singbox.Result, error)
}

type Server struct {
	deps      Dependencies
	startedAt time.Time
}

func NewServer(d Dependencies) *Server {
	return &Server{deps: d, startedAt: time.Now()}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/api/v1/status", s.handleStatus)
	mux.HandleFunc("/api/v1/plane", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || s.deps.Plane == nil {
			http.Error(w, "unavailable", 503)
			return
		}
		writeJSON(w, 200, s.deps.Plane())
	})
	mux.HandleFunc("/api/v1/summary", s.handleSummary)
	mux.HandleFunc("/api/v1/networks", s.handleNetworks)
	mux.HandleFunc("/api/v1/vpn", s.handleVPN)
	mux.HandleFunc("/api/v1/forwards", s.handleForwards)
	mux.HandleFunc("/api/v1/reconcile", s.handleReconcile)
	mux.HandleFunc("/", s.handleIndex)
	return protect(mux)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"version":    s.deps.Version,
		"proxy_port": s.deps.Settings.ProxyPort,
		"data_dir":   s.deps.Settings.DataDir,
	})
}

type statusPayload struct {
	Plane           plane.Report      `json:"plane"`
	OK              bool              `json:"ok"`
	Version         string            `json:"version"`
	UptimeSec       int64             `json:"uptime_sec"`
	SingBox         singbox.Status    `json:"sing_box"`
	Networks        netwatch.Snapshot `json:"networks"`
	VPN             []vpn.Status      `json:"vpn"`
	ReverseForwards []forward.Stats   `json:"reverse_forwards"`
}

func (s *Server) collectStatus(ctx context.Context) statusPayload {
	var nets netwatch.Snapshot
	if s.deps.Networks != nil {
		nets = s.deps.Networks.Snapshot()
	}
	var vstats []vpn.Status
	if s.deps.VPN != nil {
		vstats = s.deps.VPN.Statuses(ctx)
	}
	var fstats []forward.Stats
	if s.deps.Forwards != nil {
		fstats = s.deps.Forwards.List()
	}
	var report plane.Report
	if s.deps.Plane != nil {
		report = s.deps.Plane()
	}
	return statusPayload{Plane: report,
		OK:              true,
		Version:         s.deps.Version,
		UptimeSec:       int64(time.Since(s.startedAt).Seconds()),
		SingBox:         s.deps.SingBox.Status(),
		Networks:        nets,
		VPN:             vstats,
		ReverseForwards: fstats,
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, s.collectStatus(r.Context()))
}

// handleSummary returns plain-text status consumed by host `net-box status` (no jq needed on host).
func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := s.collectStatus(r.Context())
	var b strings.Builder
	fmt.Fprintf(&b, "netboxd:    %s (uptime %ds)\n", st.Version, st.UptimeSec)
	sb := st.SingBox
	fmt.Fprintf(&b, "sing-box:   running=%v pid=%d applies=%d reloads=%d last_apply_ok=%v\n",
		sb.Running, sb.MainPID, sb.ApplyCount, sb.ReloadCount, sb.LastApplyOK)
	if sb.LastError != "" {
		fmt.Fprintf(&b, "sb error:   %s\n", sb.LastError)
	}
	cidrs := "(none)"
	if len(sb.DirectCIDRs) > 0 {
		cidrs = strings.Join(sb.DirectCIDRs, ", ")
	}
	doms := "(none)"
	if len(sb.PrivateDomains) > 0 {
		doms = strings.Join(sb.PrivateDomains, ", ")
	}
	fmt.Fprintf(&b, "direct CIDRs: %s\n", cidrs)
	fmt.Fprintf(&b, "private domains: %s\n", doms)
	for _, v := range st.VPN {
		fmt.Fprintf(&b, "vpn.%-10s %-10s %s\n", v.Name+":", v.State, v.Detail)
	}
	if st.Plane.Error != "" {
		fmt.Fprintf(&b, "L3: %s\n", st.Plane.Error)
	}
	for _, route := range st.Plane.Routes {
		active := "blocked"
		for _, p := range route.Paths {
			if p.Healthy {
				active = p.Name
				break
			}
		}
		fmt.Fprintf(&b, "L3: %s -> %s\n", route.CIDR, active)
	}
	if len(st.ReverseForwards) == 0 {
		b.WriteString("forwards:   (none)\n")
	} else {
		for _, f := range st.ReverseForwards {
			fmt.Fprintf(&b, "forward:    %s/%d -> %s:%d [%s] active=%d total=%d err=%q\n",
				f.Protocol, f.ListenPort, s.deps.Settings.HostAddress, f.HostPort, f.Source, f.Active, f.Total, f.LastError)
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) handleNetworks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if s.deps.Networks == nil {
		writeJSON(w, http.StatusOK, netwatch.Snapshot{})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Networks.Snapshot())
}

func (s *Server) handleVPN(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		ctrl, ok := s.deps.VPN.(interface {
			SetDesired(context.Context, string, bool) error
		})
		if !ok {
			http.Error(w, "control unavailable", 503)
			return
		}
		var req struct {
			Name    string
			Enabled *bool
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil || req.Name == "" || req.Enabled == nil {
			http.Error(w, "expected name and enabled", 400)
			return
		}
		if err := ctrl.SetDesired(r.Context(), req.Name, *req.Enabled); err != nil {
			writeJSON(w, 409, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	var out []vpn.Status
	if s.deps.VPN != nil {
		out = s.deps.VPN.Statuses(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "vpn": out})
}

type forwardRequest struct {
	Protocol   string `json:"protocol"`
	ListenPort int    `json:"listen_port"`
	HostPort   int    `json:"host_port"`
	// camelCase aliases accepted for convenience
	ListenPortCamel int `json:"listenPort"`
	HostPortCamel   int `json:"hostPort"`
}

func (s *Server) handleForwards(w http.ResponseWriter, r *http.Request) {
	if s.deps.Forwards == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "forward manager unavailable"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "forwards": s.deps.Forwards.List()})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		var req forwardRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON body: " + err.Error()})
			return
		}
		lp, hp := req.ListenPort, req.HostPort
		if lp == 0 {
			lp = req.ListenPortCamel
		}
		if hp == 0 {
			hp = req.HostPortCamel
		}
		spec := config.ForwardSpec{Protocol: req.Protocol, ListenPort: lp, HostPort: hp}
		if err := s.deps.Forwards.Add(spec); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "forwards": s.deps.Forwards.List()})
	case http.MethodDelete:
		proto := r.URL.Query().Get("protocol")
		lpStr := r.URL.Query().Get("listen_port")
		if lpStr == "" {
			lpStr = r.URL.Query().Get("listenPort")
		}
		lp, err := strconv.Atoi(lpStr)
		if proto == "" || err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "query params protocol and listen_port (int) are required"})
			return
		}
		removed, err := s.deps.Forwards.Remove(proto, lp)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if !removed {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "runtime forward not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "forwards": s.deps.Forwards.List()})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
	}
}

func (s *Server) handleReconcile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if s.deps.Reconcile == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "reconcile unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	res, err := s.deps.Reconcile(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "result": res, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "unknown API endpoint"})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(webassets.IndexHTML)
}
