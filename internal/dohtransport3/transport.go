// Package dohtransport3 implements the HTTP/3 DoH transport plugin.
package dohtransport3

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"sawkins/internal/dohtransport"
)

const (
	defaultIdleTimeout  = 30 * time.Second
	defaultProbeTimeout = 500 * time.Millisecond
)

type (
	// Transport sends DoH requests over HTTP/3.
	Transport struct {
		client       *http3.Transport
		config       *tls.Config
		probeTimeout time.Duration
	}

	// Options configures the HTTP/3 transport.
	Options struct {
		TLSConfig    *tls.Config
		IdleTimeout  time.Duration
		ProbeTimeout time.Duration
	}
)

// New builds an HTTP/3 transport. The QUIC handshake uses DialEarly inside
// http3.Transport, and the TLS session cache enables 0-RTT resumption.
func New(opts Options) *Transport {
	idleTimeout := opts.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}

	probeTimeout := opts.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = defaultProbeTimeout
	}

	tlsConfig := dohtransport.CloneTLS(opts.TLSConfig)

	tlsConfig.MinVersion = tls.VersionTLS13

	return &Transport{
		config:       tlsConfig,
		probeTimeout: probeTimeout,
		client: &http3.Transport{
			TLSClientConfig: tlsConfig,
			QUICConfig: &quic.Config{
				MaxIdleTimeout: idleTimeout,
			},
		},
	}
}

// RoundTrip sends req over HTTP/3.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.client.RoundTrip(req)
}

// Probe reports whether server negotiates HTTP/3 over QUIC.
func (t *Transport) Probe(ctx context.Context, server string) error {
	address, err := dohtransport.ServerAddress(server)
	if err != nil {
		return err
	}

	tlsConfig := t.config.Clone()

	tlsConfig.NextProtos = []string{http3.NextProtoH3}

	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = address.Host
	}

	conn, err := quic.DialAddr(ctx, net.JoinHostPort(address.Host, address.Port), tlsConfig, &quic.Config{
		HandshakeIdleTimeout: t.probeTimeout,
		MaxIdleTimeout:       t.probeTimeout,
	})
	if err != nil {
		return fmt.Errorf("probe %s: %w", http3.NextProtoH3, err)
	}

	return conn.CloseWithError(0, "")
}

// Close releases the QUIC connections and UDP socket held by the transport.
func (t *Transport) Close() error {
	return t.client.Close()
}
