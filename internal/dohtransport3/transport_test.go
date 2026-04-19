package dohtransport3

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func TestTransport_RoundTrip(t *testing.T) {
	t.Parallel()

	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificates := certServer.TLS.Certificates
	certificate := certServer.Certificate()
	certServer.Close()

	pool := x509.NewCertPool()
	pool.AddCert(certificate)

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}

	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: certificates},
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
	}

	go func() { _ = server.Serve(udpConn) }()

	t.Cleanup(func() {
		_ = server.Close()
		_ = udpConn.Close()
	})

	transport := New(Options{TLSConfig: &tls.Config{RootCAs: pool}})
	t.Cleanup(func() { _ = transport.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverURL := "https://" + udpConn.LocalAddr().String() + "/dns-query"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL, bytes.NewReader([]byte("dns-query")))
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

	if string(body) != "dns-query" {
		t.Fatalf("body = %q, want dns-query", body)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	if resp.ProtoMajor != 3 {
		t.Fatalf("protocol major = %d, want 3", resp.ProtoMajor)
	}
}

func TestTransport_ProbeHTTP3(t *testing.T) {
	t.Parallel()

	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificates := certServer.TLS.Certificates
	certificate := certServer.Certificate()
	certServer.Close()

	pool := x509.NewCertPool()
	pool.AddCert(certificate)

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}

	server := &http3.Server{TLSConfig: &tls.Config{Certificates: certificates}}

	go func() { _ = server.Serve(udpConn) }()

	t.Cleanup(func() {
		_ = server.Close()
		_ = udpConn.Close()
	})

	transport := New(Options{TLSConfig: &tls.Config{RootCAs: pool}})
	t.Cleanup(func() { _ = transport.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := transport.Probe(ctx, "https://"+udpConn.LocalAddr().String()+"/dns-query"); err != nil {
		t.Fatalf("Probe: %v", err)
	}
}
