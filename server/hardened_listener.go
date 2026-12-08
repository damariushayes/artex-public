package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

type ListenerPolicy struct {
	BindAddr            string
	AllowNonLoopback    bool
	AdminPasswordActive bool
	TLSConfig           *tls.Config
}

func ListenLoopbackHardened(pol ListenerPolicy) (net.Listener, error) {
	addr := pol.BindAddr
	if addr == "" {
		addr = "127.0.0.1:8787"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("listener: invalid addr %q: %w", addr, err)
	}
	if port == "" || port == "0" {
		return nil, errors.New("listener: explicit port required")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		if !pol.AllowNonLoopback || !pol.AdminPasswordActive || pol.TLSConfig == nil || len(pol.TLSConfig.Certificates) == 0 {
			return nil, fmt.Errorf("FAIL_CLOSED: non-loopback bind %q requires explicit opt-in, admin auth, and TLS 1.3", addr)
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if pol.TLSConfig != nil {
		pol.TLSConfig.MinVersion = tls.VersionTLS13
		return tls.NewListener(ln, pol.TLSConfig), nil
	}
	return ln, nil
}

func NewHardenedHTTPServer(handler http.Handler) *http.Server {
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Del("Access-Control-Allow-Origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		handler.ServeHTTP(w, r)
	})
	return &http.Server{
		Handler:           wrapped,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
}
