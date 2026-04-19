package dotresolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"sawkins/internal/dnswire"
)

// selfSignedCertificate returns a TLS certificate for a local DoT test server.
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

// TestDoT_HealthFramed reproduces F-132: Health wrote the query without the RFC 7858 Section 3.3
// two-octet length prefix, so a DoT server read the DNS header as a length and never answered.
func TestDoT_HealthFramed(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{selfSignedCertificate(t)},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("listen TLS: %v", err)
	}

	t.Cleanup(func() { ln.Close() })

	serverErr := make(chan error, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err

			return
		}
		defer conn.Close()

		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		var prefix [2]byte

		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			serverErr <- err

			return
		}

		length := int(binary.BigEndian.Uint16(prefix[:]))

		query := make([]byte, length)

		if _, err := io.ReadFull(conn, query); err != nil {
			serverErr <- err

			return
		}

		if len(query) < 12 || query[2]&0x80 != 0 {
			serverErr <- errors.New("server received an unframed or non-query message")

			return
		}

		response := make([]byte, 12)
		copy(response, query[:2])
		response[2] = 0x80

		framed, err := dnswire.EncodeLengthPrefixed(response)
		if err != nil {
			serverErr <- err

			return
		}

		_, err = conn.Write(framed)

		serverErr <- err
	}()

	r, err := New(Config{
		Servers:    []string{ln.Addr().String()},
		Timeout:    500 * time.Millisecond,
		MaxRetries: 1,
		TLSConfig:  &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if err := r.Health(context.Background()); err != nil {
		t.Fatalf("Health() error = %v", err)
	}

	if err := <-serverErr; err != nil {
		t.Fatalf("test server: %v", err)
	}
}
