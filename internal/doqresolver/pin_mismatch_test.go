package doqresolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"sawkins/internal/tlspin"
)

// selfSignedCertificate returns a TLS certificate for a local DoQ test server.
func selfSignedCertificate(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestDoQ_PinMismatchIsNotRetried reproduces F-140: DoQ classified an SPKI pin mismatch as a
// transport failure, so the resolver retried and fell through to the next server, while DoT treats
// the mismatch as non-recoverable (F-112).
func TestDoQ_PinMismatchIsNotRetried(t *testing.T) {
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{selfSignedCertificate(t)},
		NextProtos:   []string{doqALPN},
		MinVersion:   tls.VersionTLS13,
	}, nil)
	if err != nil {
		t.Fatalf("listen QUIC: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	t.Cleanup(func() {
		cancel()
		ln.Close()
	})

	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}

			go func() {
				<-conn.Context().Done()
			}()
		}
	}()

	// A closed port stands in for the second server: without the fix the loop moves on to it and
	// returns its timeout error instead of the pin mismatch.
	second := fmt.Sprintf("127.0.0.1:%d", closedLocalUDPPort(t))

	r, err := New(Config{
		Servers:    []string{ln.Addr().String(), second},
		Timeout:    200 * time.Millisecond,
		MaxRetries: 2,
		SPKIPins:   []string{"AAAA"},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	_, err = r.Resolve(context.Background(), "example.com")
	if !errors.Is(err, tlspin.ErrPinMismatch) {
		t.Fatalf("Resolve() error = %v, want a non-retried pin mismatch", err)
	}
}
