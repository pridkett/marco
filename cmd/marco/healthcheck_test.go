package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pridkett/marco/internal/config"
)

func TestHealthcheck(t *testing.T) {
	for _, secure := range []bool{false, true} {
		status := http.StatusOK
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/readyz" {
				t.Errorf("requested %s", r.URL.Path)
			}
			w.WriteHeader(status)
		}))
		var admin config.AdminSettings
		if secure {
			server.StartTLS()
			admin.CertFile = "fullchain.pem"
		} else {
			server.Start()
		}
		defer server.Close()
		_, port, err := net.SplitHostPort(server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		admin.Listen = "0.0.0.0:" + port
		if err := healthcheck(t.Context(), admin); err != nil {
			t.Fatalf("ready server, TLS %v: %v", secure, err)
		}
		status = http.StatusServiceUnavailable
		if err := healthcheck(t.Context(), admin); err == nil || !strings.Contains(err.Error(), "503") {
			t.Fatalf("starting server, TLS %v: %v", secure, err)
		}
		server.Close()
		if err := healthcheck(t.Context(), admin); err == nil {
			t.Fatalf("stopped server passed, TLS %v", secure)
		}
	}
	if err := healthcheck(t.Context(), config.AdminSettings{}); err == nil {
		t.Fatal("passed without an admin listener")
	}
}
