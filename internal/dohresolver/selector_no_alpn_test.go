package dohresolver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sawkins/internal/dnswire"
)

// TestResolveQuery_ServerWithoutALPN covers F-159 end to end: a configured DoH server that speaks
// HTTP/1.1 but advertises no ALPN must be selected by the plugin chain and must resolve. Before the
// fix the HTTP/1.1 probe rejected it, so the whole upstream was unreachable.
func TestResolveQuery_ServerWithoutALPN(t *testing.T) {
	t.Parallel()

	query := buildQuery("example.com", dnswire.TypeA)
	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 60, RData: []byte{192, 0, 2, 1}}})

	serverURL, pool := startNoALPNDoHServer(t, response)

	r, err := New(Config{
		Servers:    []string{serverURL},
		TLSConfig:  &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result, err := r.resolveQuery(ctx, serverURL, query)
	if err != nil {
		t.Fatalf("resolveQuery() error = %v", err)
	}

	if len(result.A) != 1 {
		t.Fatalf("result.A = %d records, want 1", len(result.A))
	}

	if got := result.A[0].Addr.String(); got != "192.0.2.1" {
		t.Fatalf("result.A[0].Addr = %s, want 192.0.2.1", got)
	}
}

// startNoALPNDoHServer starts an HTTPS server that speaks HTTP/1.1 and advertises no ALPN protocol.
func startNoALPNDoHServer(t *testing.T, response []byte) (string, *x509.CertPool) {
	t.Helper()

	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificates := certServer.TLS.Certificates
	certificate := certServer.Certificate()
	certServer.Close()

	pool := x509.NewCertPool()
	pool.AddCert(certificate)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: certificates,
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, readErr := io.Copy(io.Discard, r.Body); readErr != nil {
				http.Error(w, readErr.Error(), http.StatusBadRequest)

				return
			}

			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(response)
		}),
		ReadHeaderTimeout: time.Second,
	}

	go func() { _ = srv.Serve(ln) }()

	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	return "https://" + ln.Addr().String() + "/dns-query", pool
}
