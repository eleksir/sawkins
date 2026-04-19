package tlspin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestFingerprintAndVerify(t *testing.T) {
	t.Parallel()

	cert := testCertificate(t)
	pin := Fingerprint(cert)

	if _, err := base64.StdEncoding.DecodeString(pin); err != nil {
		t.Fatalf("Fingerprint() is not base64: %v", err)
	}

	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}

	if err := VerifyConnection([]string{pin})(state); err != nil {
		t.Fatalf("VerifyConnection(correct pin) error = %v", err)
	}

	if err := VerifyConnection([]string{"AAAA"})(state); err == nil {
		t.Fatal("VerifyConnection(wrong pin) error = nil, want a mismatch")
	}

	if err := VerifyConnection([]string{pin})(tls.ConnectionState{}); !errors.Is(err, ErrNoCertificate) {
		t.Fatalf("VerifyConnection(no cert) error = %v, want ErrNoCertificate", err)
	}
}

func testCertificate(t *testing.T) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"example.com"},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}

	return cert
}
