package dohtransport11

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sawkins/internal/dohtransport"
)

// TestProbe_ServerWithoutALPN covers F-159: HTTP/1.1 does not require ALPN, and this plugin
// completes a DoH exchange with a server that selects no protocol. Probe must accept it; the h2
// and h3 probes keep requiring their ALPN tokens.
func TestProbe_ServerWithoutALPN(t *testing.T) {
	t.Parallel()

	addr, pool := newALPNTestServer(t, nil)

	transport := New(Options{TLSConfig: &tls.Config{RootCAs: pool}})
	t.Cleanup(func() { _ = transport.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := transport.Probe(ctx, "https://"+addr+"/dns-query"); err != nil {
		t.Fatalf("Probe(no ALPN) error = %v, want nil", err)
	}

	// The agreement property: a server the plugin can serve must not be rejected by Probe.
	if err := roundTripProbe(t, transport, addr); err != nil {
		t.Fatalf("RoundTrip(no ALPN) error = %v", err)
	}
}

// TestProbe_ServerWithHTTP11ALPN is the control: ALPN http/1.1 is still accepted.
func TestProbe_ServerWithHTTP11ALPN(t *testing.T) {
	t.Parallel()

	addr, pool := newALPNTestServer(t, []string{"http/1.1"})

	transport := New(Options{TLSConfig: &tls.Config{RootCAs: pool}})
	t.Cleanup(func() { _ = transport.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := transport.Probe(ctx, "https://"+addr+"/dns-query"); err != nil {
		t.Fatalf("Probe(http/1.1) error = %v, want nil", err)
	}
}

// TestProbe_RejectsWrongALPN proves the relaxation is limited to HTTP/1.1: the same no-ALPN server
// must still fail a probe that requires h2.
func TestProbe_RejectsWrongALPN(t *testing.T) {
	t.Parallel()

	addr, pool := newALPNTestServer(t, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := dohtransport.ProbeTLS(ctx, "https://"+addr+"/dns-query", &tls.Config{RootCAs: pool}, "h2"); err == nil {
		t.Fatal("ProbeTLS(h2) against a no-ALPN server = nil, want an ALPN error")
	}
}

// newALPNTestServer starts an HTTPS server that speaks HTTP/1.1. nextProtos controls its ALPN
// advertisement; nil advertises no ALPN at all.
func newALPNTestServer(t *testing.T, nextProtos []string) (string, *x509.CertPool) {
	t.Helper()

	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificates := certServer.TLS.Certificates
	certificate := certServer.Certificate()
	certServer.Close()

	pool := x509.NewCertPool()
	pool.AddCert(certificate)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: certificates,
		NextProtos:   nextProtos,
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				http.Error(w, readErr.Error(), http.StatusBadRequest)

				return
			}

			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		}),
		ReadHeaderTimeout: time.Second,
	}

	go func() { _ = srv.Serve(ln) }()

	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	return ln.Addr().String(), pool
}

func roundTripProbe(t *testing.T, transport *Transport, addr string) error {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://"+addr+"/dns-query", bytes.NewReader([]byte("dns-query")))
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	_, err = io.ReadAll(resp.Body)

	return err
}
