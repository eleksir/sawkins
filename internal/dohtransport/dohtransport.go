// Package dohtransport defines the transport contract shared by the DoH HTTP-version
// plugins and the helpers they use to probe an upstream's negotiated protocol.
package dohtransport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
)

const (
	// DefaultPort is the HTTPS port used when a DoH server URL omits one.
	DefaultPort = "443"
	// ALPNHTTP11 is the HTTP/1.1 ALPN protocol identifier.
	ALPNHTTP11 = "http/1.1"
	// ALPNHTTP2 is the HTTP/2 ALPN protocol identifier.
	ALPNHTTP2 = "h2"
	// ALPNHTTP3 is the HTTP/3 ALPN protocol identifier.
	ALPNHTTP3 = "h3"
	// sessionCacheSize bounds the TLS client session cache used for resumption.
	sessionCacheSize = 64
)

type (
	// Address is the host and port parsed from a DoH server URL.
	Address struct {
		Host string
		Port string
	}

	// Transport is one HTTP-version plugin used by the DoH resolver.
	Transport interface {
		// RoundTrip sends req through the plugin's HTTP version.
		RoundTrip(req *http.Request) (*http.Response, error)
		// Probe reports whether server negotiates the plugin's HTTP version. HTTP/1.1 also accepts
		// a server that selects no ALPN protocol, because HTTP/1.1 does not require ALPN.
		Probe(ctx context.Context, server string) error
		// Close releases the plugin's idle connections.
		Close() error
	}
)

// ServerAddress returns the host and port of a DoH server URL, defaulting the port to 443.
func ServerAddress(server string) (Address, error) {
	u, err := url.Parse(server)
	if err != nil {
		return Address{}, fmt.Errorf("parse DoH server %q: %w", server, err)
	}

	host := u.Hostname()
	if host == "" {
		return Address{}, fmt.Errorf("DoH server %q has no host", server)
	}

	port := u.Port()
	if port == "" {
		port = DefaultPort
	}

	return Address{Host: host, Port: port}, nil
}

// CloneTLS returns a clone of cfg with the project's minimum TLS version and a session
// cache for resumption. A nil cfg yields a usable default.
func CloneTLS(cfg *tls.Config) *tls.Config {
	var clone *tls.Config

	if cfg == nil {
		clone = &tls.Config{}
	} else {
		clone = cfg.Clone()
	}

	if clone.MinVersion == 0 {
		clone.MinVersion = tls.VersionTLS12
	}

	if clone.ClientSessionCache == nil {
		clone.ClientSessionCache = tls.NewLRUClientSessionCache(sessionCacheSize)
	}

	return clone
}

// ProbeTLS dials server with the given ALPN protocol and reports whether the upstream
// negotiated it. For ALPNHTTP11 a server that selects no protocol is accepted, because HTTP/1.1
// does not require ALPN (RFC 9112 Section 2.3); h2 and h3 require their token. The probe
// connection is closed before returning.
func ProbeTLS(ctx context.Context, server string, cfg *tls.Config, alpn string) error {
	address, err := ServerAddress(server)
	if err != nil {
		return err
	}

	tlsConfig := CloneTLS(cfg)

	tlsConfig.NextProtos = []string{alpn}

	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = address.Host
	}

	dialer := &tls.Dialer{Config: tlsConfig}

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address.Host, address.Port))
	if err != nil {
		return fmt.Errorf("probe %s: %w", alpn, err)
	}

	defer func() { _ = conn.Close() }()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return errors.New("probe: connection is not TLS")
	}

	if got := tlsConn.ConnectionState().NegotiatedProtocol; got != alpn {
		// HTTP/1.1 does not require ALPN (RFC 9112 Section 2.3): a server that selects no protocol
		// still speaks HTTP/1.1, so the probe accepts it. h2 and h3 require their ALPN token
		// (RFC 9113 Section 3.1, RFC 9114 Section 3.1), so an empty result stays an error there.
		if got == "" && alpn == ALPNHTTP11 {
			return nil
		}

		return fmt.Errorf("probe: server negotiated %q, want %q", got, alpn)
	}

	return nil
}
