// Package dohtransport2 implements the HTTP/2 DoH transport plugin.
package dohtransport2

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"

	"sawkins/internal/dohtransport"
)

const (
	defaultIdleConnTimeout = 30 * time.Second
)

type (
	// Transport sends DoH requests over HTTP/2.
	Transport struct {
		client *http.Transport
		config *tls.Config
	}

	// Options configures the HTTP/2 transport.
	Options struct {
		TLSConfig       *tls.Config
		IdleConnTimeout time.Duration
	}
)

// New builds an HTTP/2-only transport that keeps idle connections for IdleConnTimeout.
func New(opts Options) *Transport {
	idleTimeout := opts.IdleConnTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleConnTimeout
	}

	tlsConfig := dohtransport.CloneTLS(opts.TLSConfig)

	tlsConfig.NextProtos = []string{dohtransport.ALPNHTTP2}

	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)

	return &Transport{
		config: tlsConfig,
		client: &http.Transport{
			TLSClientConfig: tlsConfig,
			Protocols:       protocols,
			IdleConnTimeout: idleTimeout,
		},
	}
}

// RoundTrip sends req over HTTP/2.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.client.RoundTrip(req)
}

// Probe reports whether server negotiates HTTP/2.
func (t *Transport) Probe(ctx context.Context, server string) error {
	return dohtransport.ProbeTLS(ctx, server, t.config, dohtransport.ALPNHTTP2)
}

// Close releases idle HTTP/2 connections.
func (t *Transport) Close() error {
	t.client.CloseIdleConnections()

	return nil
}
