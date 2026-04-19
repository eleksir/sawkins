// Package tlspin verifies a TLS peer against a set of base64-encoded SPKI SHA-256 pins.
package tlspin

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
)

// ErrNoCertificate reports a TLS peer that presented no certificate.
// ErrPinMismatch reports that the peer's SPKI did not match any configured pin.
var (
	ErrNoCertificate = errors.New("tls: peer presented no certificate")
	ErrPinMismatch   = errors.New("tls: SPKI pin mismatch")
)

// Fingerprint returns the base64 (standard encoding) SHA-256 of a certificate's DER-encoded
// SubjectPublicKeyInfo, per RFC 7858 Section 4.2.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)

	return base64.StdEncoding.EncodeToString(sum[:])
}

// VerifyConnection returns a tls.Config.VerifyConnection callback that accepts the peer only when the
// leaf certificate's SPKI SHA-256 matches one of pins. Pins use base64 standard encoding. Unlike
// VerifyPeerCertificate, VerifyConnection also runs for a resumed session.
func VerifyConnection(pins []string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return ErrNoCertificate
		}

		return verifyFingerprint(state.PeerCertificates[0], pins)
	}
}

func verifyFingerprint(cert *x509.Certificate, pins []string) error {
	fingerprint := Fingerprint(cert)

	for _, pin := range pins {
		if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(pin)) == 1 {
			return nil
		}
	}

	return fmt.Errorf("%w (got %s)", ErrPinMismatch, fingerprint)
}
