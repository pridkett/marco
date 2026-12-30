package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/pridkett/marco/internal/config"
)

// healthcheck asks a running Marco whether its DNS listeners are ready. The
// container image has no shell or HTTP client, so Docker runs this instead.
func healthcheck(ctx context.Context, admin config.AdminSettings) error {
	if admin.Listen == "" {
		return errors.New("healthcheck requires admin.listen")
	}
	host, port, err := net.SplitHostPort(admin.Listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "localhost"
	}
	scheme := "http"
	if admin.CertFile != "" {
		scheme = "https"
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(host, port)+"/readyz", nil)
	if err != nil {
		return err
	}
	// The certificate names the public host, not the local address dialed here.
	// Nothing secret is sent and only the status is read, so it isn't verified.
	client := http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Marco is not ready: %s", response.Status)
	}
	return nil
}
