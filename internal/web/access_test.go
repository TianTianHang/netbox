package web

import (
	"net/http"
	"net/http/httptest"
	"netbox/internal/config"
	"os"
	"testing"
)

func TestAccess(t *testing.T) {
	h := protect(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	local := Local(h, "10.233.1.1", "10.233.1.2:9090")
	r := httptest.NewRequest("POST", "http://10.233.1.2:9090/", nil)
	check := func(handler http.Handler, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("got %d want %d", w.Code, want)
		}
	}
	check(local, 403)
	r.RemoteAddr = "10.233.1.1:2345"
	check(local, 403)
	r.Header.Set("X-Net-Box", "1")
	check(local, 204)
	r.Header.Set("Origin", "http://other.example")
	check(local, 403)
	r.Header.Del("Origin")
	r.Host = "other.example:9090"
	check(local, 403)
	c := config.RemoteManagement{Port: 9443, PasswordFile: t.TempDir() + "/pass", CertFile: "cert", KeyFile: "key", Allowed: []string{"192.0.2.0/24"}}
	if _, err := Remote(h, c); err == nil {
		t.Fatal("missing secret")
	}
	secret := "a-test-password-1234"
	if err := os.WriteFile(c.PasswordFile, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	remote, err := Remote(h, c)
	if err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("GET", "https://remote/", nil)
	check(remote, 401)
	r.SetBasicAuth("admin", secret)
	check(remote, 204)
	r.RemoteAddr = "10.0.0.1:443"
	check(remote, 403)
}
