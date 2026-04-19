package dohtransport2

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTransport_RoundTrip(t *testing.T) {
	t.Parallel()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)

			return
		}

		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	transport := New(Options{TLSConfig: &tls.Config{RootCAs: pool}})
	t.Cleanup(func() { _ = transport.Close() })

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+"/dns-query", bytes.NewReader([]byte("dns-query")))
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}

	if string(body) != "dns-query" {
		t.Fatalf("body = %q, want dns-query", body)
	}

	if resp.ProtoMajor != 2 {
		t.Fatalf("protocol major = %d, want 2", resp.ProtoMajor)
	}
}

func TestTransport_ProbeHTTP2(t *testing.T) {
	t.Parallel()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	transport := New(Options{TLSConfig: &tls.Config{RootCAs: pool}})
	t.Cleanup(func() { _ = transport.Close() })

	if err := transport.Probe(context.Background(), server.URL); err != nil {
		t.Fatalf("Probe: %v", err)
	}
}
