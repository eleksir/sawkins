package dohtransport11

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTransport_RoundTrip(t *testing.T) {
	t.Parallel()

	var (
		gotMethod      string
		gotBody        string
		gotContentType string
		gotAccept      string
	)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		gotAccept = r.Header.Get("Accept")

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)

			return
		}

		gotBody = string(body)

		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("dns-response"))
	}))
	t.Cleanup(server.Close)

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	transport := New(Options{TLSConfig: &tls.Config{RootCAs: pool}})
	t.Cleanup(func() { _ = transport.Close() })

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+"/dns-query", bytes.NewReader([]byte("dns-query")))
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}

	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}

	if string(body) != "dns-response" {
		t.Fatalf("body = %q, want dns-response", body)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	if resp.ProtoMajor != 1 {
		t.Fatalf("protocol major = %d, want 1", resp.ProtoMajor)
	}

	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}

	if gotBody != "dns-query" {
		t.Fatalf("request body = %q, want dns-query", gotBody)
	}

	if gotContentType != "application/dns-message" {
		t.Fatalf("Content-Type = %q, want application/dns-message", gotContentType)
	}

	if gotAccept != "application/dns-message" {
		t.Fatalf("Accept = %q, want application/dns-message", gotAccept)
	}
}

func TestTransport_ProbeHTTP11(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	transport := New(Options{TLSConfig: &tls.Config{RootCAs: pool}})
	t.Cleanup(func() { _ = transport.Close() })

	if err := transport.Probe(context.Background(), server.URL); err != nil {
		t.Fatalf("Probe: %v", err)
	}
}

// failingBody returns a read error and records whether the plugin closed it.
type failingBody struct {
	closed bool
}

func (b *failingBody) Read([]byte) (int, error) {
	return 0, errors.New("read failed")
}

func (b *failingBody) Close() error {
	b.closed = true

	return nil
}

func TestTransport_RoundTrip_ClosesBodyOnReadError(t *testing.T) {
	t.Parallel()

	body := &failingBody{}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://dns.example/dns-query", body)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}

	transport := New(Options{})

	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("RoundTrip() error = nil, want a body read error")
	}

	if !body.closed {
		t.Fatal("request body was not closed after a read error")
	}
}
