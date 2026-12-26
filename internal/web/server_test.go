package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"netbox/internal/config"
	"netbox/internal/forward"
	"netbox/internal/netwatch"
	"netbox/internal/singbox"
	"netbox/internal/vpn"
)

type fakeWatcher struct {
	snap netwatch.Snapshot
}

func (f *fakeWatcher) Snapshot() netwatch.Snapshot { return f.snap }

func getFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func testDependencies(t *testing.T, withBackends bool) (Dependencies, *int32) {
	t.Helper()
	d := t.TempDir()
	s := config.DefaultSettings()
	s.DataDir = d
	s.VPN.Extra = map[string]config.VPNExtraSettings{}
	s.Normalize()

	sbDir := filepath.Join(d, "sing-box")
	sb := singbox.NewManager("sing-box", sbDir, filepath.Join(sbDir, "config.json"), "", s.ProxyPort)
	sb.SetHooks(
		func(context.Context, string) error { return nil },
		func() int { return 4242 },
		func(int) error { return nil },
	)
	sb.SetReadyFn(func() bool { return true })
	if _, err := sb.Apply(context.Background(), singbox.RenderInput{
		Settings:    s,
		DirectCIDRs: []string{"100.64.0.0/10"},
		PrivateGroups: []singbox.PrivateGroup{
			{Domains: []string{".ts.net"}, Servers: []string{"100.100.100.100"}},
		},
	}); err != nil {
		t.Fatalf("initial singbox apply: %v", err)
	}

	var calls int32
	deps := Dependencies{
		Version:  "0.3.0-test",
		Settings: s,
		SingBox:  sb,
	}

	if withBackends {
		fwd := forward.NewManager("127.0.0.1", d, []int{s.ManagementPort, s.ProxyPort, s.DNSPort})
		declaredListen := getFreePort(t)
		if err := fwd.ApplyDeclared([]config.ForwardSpec{
			{Protocol: "tcp", ListenPort: declaredListen, HostPort: getFreePort(t)},
		}); err != nil {
			t.Fatalf("ApplyDeclared: %v", err)
		}
		t.Cleanup(fwd.Close)
		deps.Forwards = fwd
		deps.Networks = &fakeWatcher{snap: netwatch.Snapshot{
			Interfaces: []netwatch.InterfaceInfo{{
				Name: "wg0", Index: 7, Up: true, Prefix: "wg",
				Addrs: []string{"10.9.0.2/24"}, CIDRs: []string{"10.9.0.0/24"}, Tables: []int{254},
			}},
			CIDRs: []string{"10.9.0.0/24"},
		}}
		deps.VPN = vpn.NewManager(s)
		deps.Reconcile = func(context.Context) (singbox.Result, error) {
			atomic.AddInt32(&calls, 1)
			return singbox.Result{Applied: true}, nil
		}
	}

	return deps, &calls
}

func newTestServer(t *testing.T, withBackends bool) (*httptest.Server, *int32) {
	t.Helper()
	deps, calls := testDependencies(t, withBackends)
	srv := NewServer(deps)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, calls
}

func doReq(t *testing.T, method, url string, body []byte) (int, string, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Net-Box", "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), b
}

func TestServerEndpoints(t *testing.T) {
	ts, reconcileCalls := newTestServer(t, true)
	base := ts.URL

	// /healthz
	code, _, body := doReq(t, http.MethodGet, base+"/healthz", nil)
	if code != http.StatusOK {
		t.Fatalf("healthz status=%d body=%s", code, body)
	}
	var hz map[string]any
	if err := json.Unmarshal(body, &hz); err != nil {
		t.Fatal(err)
	}
	if hz["ok"] != true || hz["version"] != "0.3.0-test" {
		t.Fatalf("unexpected healthz payload: %v", hz)
	}

	// index HTML + unknown API 404
	code, ct, body := doReq(t, http.MethodGet, base+"/", nil)
	if code != http.StatusOK || !strings.Contains(ct, "text/html") || len(body) == 0 {
		t.Fatalf("index failed: code=%d ct=%q", code, ct)
	}
	html := string(body)
	for _, want := range []string{
		"/api/v1/status", "/api/v1/reconcile", "/api/v1/forwards",
		"reverse_forwards", "direct_cidrs", "private_domains", "reload_count",
		"listen_port", "host_port", "net-box 控制台", "net-box on | off | status | reload | ui",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("embedded console HTML missing expected marker %q", want)
		}
	}
	for _, forbidden := range []string{"<script src=", "<link rel=\"stylesheet\" href=\"http", "https://cdn."} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("embedded console must not load external CDN resources (found %q)", forbidden)
		}
	}
	code, _, _ = doReq(t, http.MethodGet, base+"/api/v1/does-not-exist", nil)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown API, got %d", code)
	}

	// /api/v1/status
	code, _, body = doReq(t, http.MethodGet, base+"/api/v1/status", nil)
	if code != http.StatusOK {
		t.Fatalf("status code=%d body=%s", code, body)
	}
	var st statusPayload
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	if !st.OK || st.Version != "0.3.0-test" {
		t.Fatalf("unexpected status header: %+v", st)
	}
	if st.SingBox.MainPID != 4242 || !st.SingBox.Running || !st.SingBox.LastApplyOK {
		t.Fatalf("unexpected sing_box status: %+v", st.SingBox)
	}
	if len(st.Networks.CIDRs) != 1 || st.Networks.CIDRs[0] != "10.9.0.0/24" {
		t.Fatalf("unexpected networks in status: %+v", st.Networks)
	}
	if len(st.VPN) != 3 { // tailscale, wireguard, easytier (disabled placeholders)
		t.Fatalf("expected 3 VPN entries, got %d", len(st.VPN))
	}
	if len(st.ReverseForwards) != 1 || st.ReverseForwards[0].Source != "nixos" {
		t.Fatalf("unexpected reverse forwards: %+v", st.ReverseForwards)
	}
	if code, _, _ = doReq(t, http.MethodPost, base+"/api/v1/status", nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/status should be 405, got %d", code)
	}

	// /api/v1/summary (plain text for `net-box status`)
	code, ct, body = doReq(t, http.MethodGet, base+"/api/v1/summary", nil)
	if code != http.StatusOK || !strings.Contains(ct, "text/plain") {
		t.Fatalf("summary failed: %d %s", code, ct)
	}
	summary := string(body)
	for _, want := range []string{"netboxd:    0.3.0-test", "sing-box:   running=true pid=4242", "direct CIDRs: 100.64.0.0/10", "vpn.tailscale:", "forward:"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}

	// /api/v1/networks & /api/v1/vpn
	code, _, body = doReq(t, http.MethodGet, base+"/api/v1/networks", nil)
	if code != http.StatusOK || !strings.Contains(string(body), "10.9.0.0/24") || !strings.Contains(string(body), `"wg0"`) {
		t.Fatalf("networks endpoint bad: %d %s", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, base+"/api/v1/vpn", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"tailscale"`) {
		t.Fatalf("vpn endpoint bad: %d %s", code, body)
	}

	// /api/v1/forwards lifecycle
	code, _, body = doReq(t, http.MethodPost, base+"/api/v1/forwards", []byte("{not-json"))
	if code != http.StatusBadRequest {
		t.Fatalf("invalid JSON should be 400, got %d", code)
	}

	code, _, body = doReq(t, http.MethodPost, base+"/api/v1/forwards", []byte(`{"protocol":"tcp","listen_port":7895,"host_port":22}`))
	if code != http.StatusBadRequest {
		t.Fatalf("reserved port should be 400, got %d: %s", code, body)
	}

	lp1 := getFreePort(t)
	hp1 := getFreePort(t)
	code, _, body = doReq(t, http.MethodPost, base+"/api/v1/forwards", []byte(`{"protocol":"tcp","listen_port":`+itoa(lp1)+`,"host_port":`+itoa(hp1)+`}`))
	if code != http.StatusOK {
		t.Fatalf("add forward failed: %d %s", code, body)
	}

	lp2 := getFreePort(t)
	hp2 := getFreePort(t)
	code, _, _ = doReq(t, http.MethodPost, base+"/api/v1/forwards", []byte(`{"protocol":"udp","listenPort":`+itoa(lp2)+`,"hostPort":`+itoa(hp2)+`}`))
	if code != http.StatusOK {
		t.Fatalf("add camelCase forward failed: %d", code)
	}

	code, _, body = doReq(t, http.MethodGet, base+"/api/v1/forwards", nil)
	if code != http.StatusOK {
		t.Fatal("GET forwards failed")
	}
	var fl struct {
		OK       bool            `json:"ok"`
		Forwards []forward.Stats `json:"forwards"`
	}
	if err := json.Unmarshal(body, &fl); err != nil || len(fl.Forwards) != 3 {
		t.Fatalf("expected 3 forwards, got %+v err=%v", fl, err)
	}

	// DELETE errors: bad query, not found, declared immutable
	if code, _, _ = doReq(t, http.MethodDelete, base+"/api/v1/forwards?protocol=tcp", nil); code != http.StatusBadRequest {
		t.Fatalf("DELETE missing listen_port should be 400, got %d", code)
	}
	if code, _, _ = doReq(t, http.MethodDelete, base+"/api/v1/forwards?protocol=tcp&listen_port=59999", nil); code != http.StatusNotFound {
		t.Fatalf("DELETE non-existent should be 404, got %d", code)
	}
	if code, _, body = doReq(t, http.MethodDelete, base+"/api/v1/forwards?protocol=tcp&listen_port="+itoa(st.ReverseForwards[0].ListenPort), nil); code != http.StatusBadRequest {
		t.Fatalf("DELETE declared forward should be 400, got %d %s", code, body)
	}
	if code, _, _ = doReq(t, http.MethodDelete, base+"/api/v1/forwards?protocol=tcp&listen_port="+itoa(lp1), nil); code != http.StatusOK {
		t.Fatalf("DELETE runtime forward failed: %d", code)
	}
	if code, _, _ = doReq(t, http.MethodDelete, base+"/api/v1/forwards?protocol=tcp&listen_port="+itoa(lp1), nil); code != http.StatusNotFound {
		t.Fatalf("second DELETE should be 404, got %d", code)
	}
	if code, _, _ = doReq(t, http.MethodPut, base+"/api/v1/forwards", nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT forwards should be 405, got %d", code)
	}

	// /api/v1/reconcile
	code, _, body = doReq(t, http.MethodPost, base+"/api/v1/reconcile", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"ok":true`) || atomic.LoadInt32(reconcileCalls) != 1 {
		t.Fatalf("reconcile failed: %d %s calls=%d", code, body, atomic.LoadInt32(reconcileCalls))
	}
	if code, _, _ = doReq(t, http.MethodGet, base+"/api/v1/reconcile", nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET reconcile should be 405, got %d", code)
	}
}

func TestServerNilOptionalBackends(t *testing.T) {
	ts, _ := newTestServer(t, false)
	base := ts.URL

	if code, _, _ := doReq(t, http.MethodGet, base+"/healthz", nil); code != http.StatusOK {
		t.Fatalf("healthz with nil backends got %d", code)
	}
	if code, _, body := doReq(t, http.MethodGet, base+"/api/v1/status", nil); code != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("status with nil backends got %d %s", code, body)
	}
	if code, _, _ := doReq(t, http.MethodGet, base+"/api/v1/networks", nil); code != http.StatusOK {
		t.Fatalf("networks with nil backend got %d", code)
	}
	if code, _, body := doReq(t, http.MethodGet, base+"/api/v1/vpn", nil); code != http.StatusOK || !strings.Contains(string(body), `"vpn"`) {
		t.Fatalf("vpn with nil backend got %d %s", code, body)
	}
	if code, _, _ := doReq(t, http.MethodGet, base+"/api/v1/forwards", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("forwards with nil manager should be 503, got %d", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, base+"/api/v1/reconcile", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("reconcile with nil func should be 503, got %d", code)
	}
}

func itoa(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}
