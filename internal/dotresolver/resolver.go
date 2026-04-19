// Package dotresolver provides DNS resolution over TLS (RFC 7858).
package dotresolver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"sawkins/internal/dnswire"
	"sawkins/internal/resolver"
	"sawkins/internal/tlspin"
)

var (
	// ErrAllSrvFailed reports that every configured DoT server failed.
	ErrAllSrvFailed = errors.New("all servers failed")
)

const (
	// DefaultTimeout is the default per-query timeout.
	DefaultTimeout = 2 * time.Second
	// DefaultMaxRetries is the default number of query attempts.
	DefaultMaxRetries = 3
	// DefaultPort is the DoT server port used when a server omits one.
	DefaultPort = 853

	// sessionCacheSize bounds the TLS client session cache used for resumption.
	sessionCacheSize = 64
	// serverFailCooldown is how long a server that failed DoT is remembered (RFC 7858 Section 3.1).
	serverFailCooldown = time.Hour
)

type (
	// RecordEntry is one address record together with its TTL.
	RecordEntry struct {
		Addr net.IP
		TTL  time.Duration
	}

	// Result is the answer of one resolution.
	Result struct {
		A      []RecordEntry
		AAAA   []RecordEntry
		CNAMEs []string
	}

	// Config configures the DNS-over-TLS resolver.
	Config struct {
		TLSConfig  *tls.Config
		SPKIPins   []string
		HostName   string
		Servers    []string
		Timeout    time.Duration
		MaxRetries int
	}

	// Resolver resolves names over DNS-over-TLS.
	Resolver struct {
		servers   []string
		tlsConfig *tls.Config
		hostName  string
		// failUntil holds, per server, the Unix-nano time until which it is skipped because it did
		// not speak DoT. Zero means healthy.
		failUntil  []atomic.Int64
		timeout    time.Duration
		maxRetries int
		serverIdx  atomic.Uint32
	}
)

// New builds a Resolver from cfg, applying defaults for unset values.
func New(cfg Config) (*Resolver, error) {
	if len(cfg.Servers) == 0 {
		return nil, errors.New("at least one DoT server is required")
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}

	hostName := cfg.HostName

	for _, s := range cfg.Servers {
		if err := validateServerPort(s); err != nil {
			return nil, err
		}
	}

	tlsConfig := cfg.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{
			ServerName: hostName,
			MinVersion: tls.VersionTLS12,
		}
	} else {
		tlsConfig = tlsConfig.Clone()

		if tlsConfig.ServerName == "" {
			tlsConfig.ServerName = hostName
		}
	}

	if tlsConfig.ClientSessionCache == nil {
		tlsConfig.ClientSessionCache = tls.NewLRUClientSessionCache(sessionCacheSize)
	}

	if len(cfg.SPKIPins) > 0 {
		// RFC 7858 Section 4.2: the SPKI pin is the authentication, so PKIX verification is skipped.
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = tlspin.VerifyConnection(cfg.SPKIPins)
	}

	servers := make([]string, len(cfg.Servers))
	for i, s := range cfg.Servers {
		servers[i] = formatServerAddress(s)
	}

	return &Resolver{
		servers:    servers,
		timeout:    timeout,
		maxRetries: maxRetries,
		tlsConfig:  tlsConfig,
		hostName:   hostName,
		failUntil:  make([]atomic.Int64, len(servers)),
	}, nil
}

// Resolve returns the addresses for hostname, retrying across servers.
func (r *Resolver) Resolve(ctx context.Context, hostname string) (Result, error) {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))

	var lastErr error

	previousServer := ""

	for i := range r.maxRetries {
		serverIdx := r.nextServer()
		server := r.servers[serverIdx]

		if i > 0 {
			timer := time.NewTimer(resolver.RetryBackoff(previousServer, server))

			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()

				return Result{}, ctx.Err()
			}
		}

		previousServer = server

		result, err := r.resolveHost(ctx, server, hostname)
		if err == nil {
			r.markServerHealthy(serverIdx)

			return result, nil
		}

		if errors.Is(err, tlspin.ErrPinMismatch) {
			// RFC 7858 Section 4.2: an SPKI validation failure is non-recoverable; do not retry or
			// fall through to another server.
			return Result{}, err
		}

		if isTransportFailure(err) {
			r.markServerFailed(serverIdx)
		}

		lastErr = err

		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		default:
		}
	}

	if lastErr != nil {
		return Result{}, lastErr
	}

	return Result{}, ErrAllSrvFailed
}

// nextServer advances the round-robin index and returns the first server that is not in a DoT
// failure cooldown. If every server is cooling down, it falls back to the round-robin pick so a
// change in reachability is still detected (RFC 7858 Section 3.1).
func (r *Resolver) nextServer() int {
	n := len(r.servers)
	start := int(r.serverIdx.Add(1)-1) % n
	now := time.Now().UnixNano()

	for offset := range n {
		candidate := (start + offset) % n
		if r.failUntil[candidate].Load() <= now {
			return candidate
		}
	}

	return start
}

func (r *Resolver) markServerFailed(idx int) {
	r.failUntil[idx].Store(time.Now().Add(serverFailCooldown).UnixNano())
}

func (r *Resolver) markServerHealthy(idx int) {
	r.failUntil[idx].Store(0)
}

// isTransportFailure reports whether err means the server did not speak DoT (dial failure, TLS
// handshake failure, or a timeout) rather than answering with an error RCODE.
func isTransportFailure(err error) bool {
	if errors.Is(err, resolver.ErrUnreachable) {
		return true
	}

	var netErr net.Error

	return errors.As(err, &netErr) && netErr.Timeout()
}

func (r *Resolver) resolveHost(ctx context.Context, server, hostname string) (Result, error) {
	type queryResult struct {
		err    error
		result Result
	}

	ch := make(chan queryResult, 2)

	for _, qtype := range []uint16{dnswire.TypeA, dnswire.TypeAAAA} {
		go func() {
			query := dnswire.BuildQuery(hostname, qtype)

			result, err := r.resolveQuery(ctx, server, query)

			ch <- queryResult{err: err, result: result}
		}()
	}

	var (
		merged   Result
		errCount int
		lastErr  error
	)

	for range 2 {
		qr := <-ch

		if qr.err != nil {
			errCount++

			lastErr = qr.err

			continue
		}

		for _, entry := range qr.result.A {
			found := false

			for _, existing := range merged.A {
				if existing.Addr.Equal(entry.Addr) {
					found = true

					break
				}
			}

			if !found {
				merged.A = append(merged.A, entry)
			}
		}

		for _, entry := range qr.result.AAAA {
			found := false

			for _, existing := range merged.AAAA {
				if existing.Addr.Equal(entry.Addr) {
					found = true

					break
				}
			}

			if !found {
				merged.AAAA = append(merged.AAAA, entry)
			}
		}

		for _, cname := range qr.result.CNAMEs {
			if !slices.Contains(merged.CNAMEs, cname) {
				merged.CNAMEs = append(merged.CNAMEs, cname)
			}
		}
	}

	if errCount == 2 {
		return Result{}, lastErr
	}

	return merged, nil
}

func (r *Resolver) resolveQuery(ctx context.Context, server string, query []byte) (Result, error) {
	conn, err := r.dialTLS(ctx, server)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w (%w)", server, resolver.ErrUnreachable, err)
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	if err := conn.SetWriteDeadline(time.Now().Add(r.timeout)); err != nil {
		return Result{}, fmt.Errorf("set write deadline: %w", err)
	}

	// RFC 7858 Section 3.3: messages in an established DoT session use the RFC 1035 4.2.2
	// two-octet length field.
	framed, err := dnswire.EncodeLengthPrefixed(query)
	if err != nil {
		return Result{}, fmt.Errorf("frame query: %w", err)
	}

	_, err = conn.Write(framed)
	if err != nil {
		return Result{}, fmt.Errorf("write query: %w", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(r.timeout)); err != nil {
		return Result{}, fmt.Errorf("set read deadline: %w", err)
	}

	lengthBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, lengthBuf); err != nil {
		if ctx.Err() != nil {
			return Result{}, fmt.Errorf("read length prefix: %w", ctx.Err())
		}

		return Result{}, fmt.Errorf("read length prefix: %w", err)
	}

	length := int(lengthBuf[0])<<8 | int(lengthBuf[1])
	if length > 65535 {
		return Result{}, errors.New("response too large")
	}

	response := make([]byte, length)
	if _, err := io.ReadFull(conn, response); err != nil {
		if ctx.Err() != nil {
			return Result{}, fmt.Errorf("read response: %w", ctx.Err())
		}

		return Result{}, fmt.Errorf("read response: %w", err)
	}

	if err := dnswire.ValidateResponse(query, response); err != nil {
		return Result{}, fmt.Errorf("%s: %w", server, err)
	}

	return parseDNSResponse(response)
}

func (r *Resolver) dialTLS(ctx context.Context, server string) (*tls.Conn, error) {
	var d net.Dialer

	dialCtx, dialCancel := context.WithTimeout(ctx, r.timeout)
	defer dialCancel()

	rawConn, err := d.DialContext(dialCtx, "tcp", server)
	if err != nil {
		return nil, err
	}

	tlsConn := tls.Client(rawConn, r.tlsConfigFor(server))

	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		rawConn.Close()

		return nil, err
	}

	return tlsConn, nil
}

// Close releases the resolver's idle TLS connections.
func (r *Resolver) Close() error {
	return nil
}

// Health performs one framed query to verify the primary server is reachable.
func (r *Resolver) Health(ctx context.Context) error {
	if len(r.servers) == 0 {
		return errors.New("no servers configured")
	}

	server := r.servers[0]
	query := dnswire.BuildQuery(".", dnswire.TypeA)

	conn, err := r.dialTLS(ctx, server)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	// RFC 7858 Section 3.3: the probe carries the same two-octet length prefix as a resolve query
	// (F-132).
	framed, err := dnswire.EncodeLengthPrefixed(query)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	_, err = conn.Write(framed)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(r.timeout)); err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	var lengthBuf [2]byte

	if _, err := io.ReadFull(conn, lengthBuf[:]); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("health check: %w", ctx.Err())
		}

		return fmt.Errorf("health check: %w", err)
	}

	length := int(lengthBuf[0])<<8 | int(lengthBuf[1])
	if length > 65535 {
		return errors.New("health check: response too large")
	}

	buf := make([]byte, length)
	if _, err := io.ReadFull(conn, buf); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("health check: %w", ctx.Err())
		}

		return fmt.Errorf("health check: %w", err)
	}

	return nil
}

// Servers returns the configured DoT endpoints in chain order.
func (r *Resolver) Servers() []string {
	result := make([]string, len(r.servers))
	copy(result, r.servers)

	return result
}

func extractHost(serverURL string) string {
	// A configured DoT server is "host" or "host:port". SplitHostPort resolves a bracketed IPv6
	// literal to the bare address a TLS ServerName needs (RFC 8310 Section 3.1).
	if host, _, err := net.SplitHostPort(serverURL); err == nil {
		return host
	}

	return strings.TrimSuffix(strings.TrimPrefix(serverURL, "["), "]")
}

// tlsConfigFor returns the TLS config for one server. When no host name override is configured, the
// ServerName is derived per server so every certificate in a multi-server chain is verified against
// its own name (RFC 8310 Section 3.1).
func (r *Resolver) tlsConfigFor(server string) *tls.Config {
	if r.hostName != "" || r.tlsConfig.ServerName != "" {
		return r.tlsConfig
	}

	cfg := r.tlsConfig.Clone()

	cfg.ServerName = extractHost(server)

	return cfg
}

// validateServerPort rejects an explicit port 53, which RFC 7858 Section 3.1 forbids for DoT.
func validateServerPort(server string) error {
	_, portStr, err := net.SplitHostPort(server)
	if err != nil {
		portStr = "" // Bare host or IPv6 literal: the default port applies.
	}

	if portStr == "" {
		return nil
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid DoT server port %q", portStr)
	}

	if port == 53 {
		return errors.New("DoT must not use port 53")
	}

	return nil
}

// formatServerAddress returns the server with an explicit default port when it omits one.
func formatServerAddress(server string) string {
	return resolver.FormatServerAddress(server, DefaultPort)
}

func parseDNSResponse(data []byte) (Result, error) {
	if len(data) < 12 {
		return Result{}, errors.New("response too short")
	}

	// RFC 7766 Section 5: a truncated response must not be used.
	if data[2]&0x02 != 0 {
		return Result{}, resolver.ErrTruncated
	}

	rcode := data[3] & 0x0F
	if rcode == 2 {
		return Result{}, resolver.ErrServFail
	}

	if rcode == 3 {
		return Result{}, &resolver.NegativeTTLError{
			Err: resolver.ErrNxDomain,
			TTL: dnswire.NegativeTTL(data),
		}
	}

	if rcode == 5 {
		return Result{}, resolver.ErrRefused
	}

	dnswireResult, err := dnswire.ParseDNSResponseFull(data)
	if err != nil {
		return Result{}, err
	}

	result := Result{}

	aRecords := make([]RecordEntry, 0, len(dnswireResult.A))
	for _, entry := range dnswireResult.A {
		if ip, ok := entry.Rdata.(net.IP); ok {
			aRecords = append(aRecords, RecordEntry{
				Addr: ip,
				TTL:  time.Duration(entry.TTL) * time.Second,
			})
		}
	}

	if len(aRecords) > 0 {
		result.A = aRecords
	}

	aaaaRecords := make([]RecordEntry, 0, len(dnswireResult.AAAA))
	for _, entry := range dnswireResult.AAAA {
		if ip, ok := entry.Rdata.(net.IP); ok {
			aaaaRecords = append(aaaaRecords, RecordEntry{
				Addr: ip,
				TTL:  time.Duration(entry.TTL) * time.Second,
			})
		}
	}

	if len(aaaaRecords) > 0 {
		result.AAAA = aaaaRecords
	}

	result.CNAMEs = dnswireResult.CNAMEs

	if len(result.A) == 0 && len(result.AAAA) == 0 {
		if ttl := dnswire.NegativeTTL(data); ttl > 0 {
			return Result{}, &resolver.NegativeTTLError{Err: resolver.ErrNoData, TTL: ttl}
		}
	}

	return result, nil
}
