// Package doqresolver provides DNS resolution over QUIC (RFC 9250).
package doqresolver

import (
	"bytes"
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

	"github.com/quic-go/quic-go"
)

var (
	// ErrAllSrvFailed reports that every configured DoQ server failed.
	ErrAllSrvFailed = errors.New("all servers failed")
)

const (
	// DefaultTimeout is the default per-query timeout.
	DefaultTimeout = 2 * time.Second
	// DefaultMaxRetries is the default number of query attempts.
	DefaultMaxRetries = 3
	// DefaultPort is the DoQ server port used when a server omits one.
	DefaultPort = 853
	doqALPN     = "doq"
	// sessionCacheSize bounds the TLS client session cache used for resumption.
	sessionCacheSize = 64
	// maxDNSMessageSize is the largest DNS message the 16-bit length prefix can frame (RFC 9250 §4.2).
	maxDNSMessageSize = 65535
	// serverFailCooldown is how long a server that failed DoQ is remembered (RFC 9250 §5.2).
	serverFailCooldown = time.Hour
	// DoQ application error codes (RFC 9250 Section 4.3).
	doqNoError          quic.ApplicationErrorCode = 0x0
	doqInternalError    quic.ApplicationErrorCode = 0x1
	doqProtocolError    quic.ApplicationErrorCode = 0x2
	doqRequestCancelled quic.ApplicationErrorCode = 0x3
	doqExcessiveLoad    quic.ApplicationErrorCode = 0x4
	doqUnspecifiedError quic.ApplicationErrorCode = 0x5
	doqErrorReserved    quic.ApplicationErrorCode = 0xd098ea5e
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

	// Config configures the DNS-over-QUIC resolver.
	Config struct {
		TLSConfig  *tls.Config
		SPKIPins   []string
		HostName   string
		Servers    []string
		Timeout    time.Duration
		MaxRetries int
	}

	// Resolver resolves names over DNS-over-QUIC.
	Resolver struct {
		tlsConfig  *tls.Config
		hostName   string
		servers    []string
		failUntil  []atomic.Int64
		timeout    time.Duration
		maxRetries int
		serverIdx  atomic.Uint32
	}
)

// New builds a Resolver from cfg, applying defaults for unset values.
func New(cfg Config) (*Resolver, error) {
	if len(cfg.Servers) == 0 {
		return nil, errors.New("at least one DoQ server is required")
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

	servers := make([]string, len(cfg.Servers))
	for i, s := range cfg.Servers {
		servers[i] = formatServerAddress(s)
	}

	tlsConfig := cfg.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{
			ServerName:         hostName,
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: false,
			NextProtos:         []string{doqALPN},
		}
	} else {
		tlsConfig = tlsConfig.Clone()

		if tlsConfig.ServerName == "" {
			tlsConfig.ServerName = hostName
		}

		if len(tlsConfig.NextProtos) == 0 {
			tlsConfig.NextProtos = []string{doqALPN}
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

	return &Resolver{
		servers:    servers,
		failUntil:  make([]atomic.Int64, len(servers)),
		timeout:    timeout,
		maxRetries: maxRetries,
		tlsConfig:  tlsConfig,
		hostName:   hostName,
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
			// RFC 7858 Section 4.2 via RFC 8310: an SPKI validation failure is non-recoverable; do not
			// retry or fall through to another server (DoT parity, F-140).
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

// nextServer advances the round-robin index and returns the first server that is not in a DoQ failure
// cooldown. If every server is cooling down, it falls back to the round-robin pick so a change in
// reachability is still detected (RFC 9250 Section 5.2).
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

// isTransportFailure reports whether err means the server did not speak DoQ (dial failure or timeout)
// rather than answering with an error RCODE.
func isTransportFailure(err error) bool {
	if errors.Is(err, resolver.ErrUnreachable) {
		return true
	}

	var netErr net.Error

	return errors.As(err, &netErr) && netErr.Timeout()
}

// doqErrorCode maps err to a DoQ application error code; an unknown code becomes
// DOQ_UNSPECIFIED_ERROR (RFC 9250 Section 4.3).
func doqErrorCode(err error) quic.ApplicationErrorCode {
	if appErr, ok := errors.AsType[*quic.ApplicationError](err); ok {
		switch appErr.ErrorCode {
		case doqNoError, doqInternalError, doqProtocolError, doqRequestCancelled, doqExcessiveLoad, doqUnspecifiedError, doqErrorReserved:
			return appErr.ErrorCode
		}
	}

	return doqUnspecifiedError
}

func (r *Resolver) resolveHost(ctx context.Context, server, hostname string) (Result, error) {
	type queryResult struct {
		err    error
		result Result
	}

	ch := make(chan queryResult, 2)

	for _, qtype := range []uint16{dnswire.TypeA, dnswire.TypeAAAA} {
		go func() {
			query := buildQuery(hostname, qtype)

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
	conn, err := r.dialQUIC(ctx, server)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w (%w)", server, resolver.ErrUnreachable, err)
	}

	defer func() { _ = conn.CloseWithError(0, "") }()

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	if err := stream.SetWriteDeadline(time.Now().Add(r.timeout)); err != nil {
		return Result{}, fmt.Errorf("set write deadline: %w", err)
	}

	// RFC 9250 Section 4.2: the message is a 2-octet length field followed by the message content.
	framed, err := dnswire.EncodeLengthPrefixed(query)
	if err != nil {
		return Result{}, fmt.Errorf("frame query: %w", err)
	}

	_, err = stream.Write(framed)
	if err != nil {
		return Result{}, fmt.Errorf("write query: %w", err)
	}

	err = stream.Close()
	if err != nil {
		return Result{}, fmt.Errorf("close stream: %w", err)
	}

	if err := stream.SetReadDeadline(time.Now().Add(r.timeout)); err != nil {
		return Result{}, fmt.Errorf("set read deadline: %w", err)
	}

	// RFC 9250 Section 4.3.1: canceling a request issues STOP_SENDING with the DoQ request-canceled code.
	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			stream.CancelRead(quic.StreamErrorCode(doqRequestCancelled))
		case <-done:
		}
	}()

	response, err := readStreamAll(stream)
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}

		return Result{}, fmt.Errorf("read response (doq error %#x): %w", doqErrorCode(err), err)
	}

	return parseFramedDNSResponse(query, response)
}

func (r *Resolver) dialQUIC(ctx context.Context, server string) (*quic.Conn, error) {
	tlsConf := r.tlsConfig
	if tlsConf == nil {
		tlsConf = &tls.Config{
			ServerName: r.hostName,
			MinVersion: tls.VersionTLS13,
		}
	}

	if tlsConf.ServerName == "" {
		clone := tlsConf.Clone()

		clone.ServerName = extractHost(server)

		tlsConf = clone
	}

	keepAlive := max(r.timeout/2, 15*time.Second)

	quicConfig := &quic.Config{
		HandshakeIdleTimeout: r.timeout,
		MaxIdleTimeout:       r.timeout,
		KeepAlivePeriod:      keepAlive,
	}

	return quic.DialAddr(ctx, server, tlsConf, quicConfig)
}

// Close releases the resolver's idle QUIC connections.
func (r *Resolver) Close() error {
	return nil
}

// Health performs one query to verify the primary server is reachable.
func (r *Resolver) Health(ctx context.Context) error {
	if len(r.servers) == 0 {
		return errors.New("no servers configured")
	}

	server := r.servers[0]
	query := buildQuery(".", dnswire.TypeA)

	conn, err := r.dialQUIC(ctx, server)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	defer func() { _ = conn.CloseWithError(0, "") }()

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	defer stream.Close()

	framed, err := dnswire.EncodeLengthPrefixed(query)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	_, err = stream.Write(framed)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	err = stream.Close()
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	_, err = readStreamAll(stream)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	return nil
}

// buildQuery returns a DoQ query. RFC 9250 Section 4.2.1 pins the DNS Message ID to 0 because a
// DoQ response is matched to its query by stream, not by transaction ID. RFC 9250 Section 5.4 also
// requires padding; the query is padded to a fixed block size with the EDNS(0) Padding option.
func buildQuery(hostname string, qtype uint16) []byte {
	return dnswire.BuildQueryWithPadding(hostname, qtype, dnswire.FixedQueryID, dnswire.PaddingBlockSize)
}

// parseFramedDNSResponse strips the RFC 9250 Section 4.2 two-octet length field, validates that
// the message belongs to query, and parses it.
func parseFramedDNSResponse(query, data []byte) (Result, error) {
	msg, err := dnswire.DecodeLengthPrefixed(data)
	if err != nil {
		return Result{}, err
	}

	if err := dnswire.ValidateResponse(query, msg); err != nil {
		return Result{}, err
	}

	return parseDNSResponse(msg)
}

// Servers returns the configured DoQ endpoints in chain order.
func (r *Resolver) Servers() []string {
	result := make([]string, len(r.servers))
	copy(result, r.servers)

	return result
}

func readStreamAll(stream io.Reader) ([]byte, error) {
	var buf bytes.Buffer

	_, err := io.Copy(&buf, io.LimitReader(stream, maxDNSMessageSize+3))
	if err != nil {
		return nil, err
	}

	if buf.Len() > maxDNSMessageSize+2 {
		return nil, fmt.Errorf("response exceeds %d bytes", maxDNSMessageSize+2)
	}

	return buf.Bytes(), nil
}

func extractHost(serverURL string) string {
	// A configured DoQ server is "host" or "host:port". SplitHostPort resolves a bracketed IPv6
	// literal to the bare address a TLS ServerName needs (RFC 8310 Section 3.1).
	if host, _, err := net.SplitHostPort(serverURL); err == nil {
		return host
	}

	return strings.TrimSuffix(strings.TrimPrefix(serverURL, "["), "]")
}

// validateServerPort rejects an explicit port 53, which RFC 9250 Section 4.1.1 forbids for DoQ.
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
		return fmt.Errorf("invalid DoQ server port %q", portStr)
	}

	if port == 53 {
		return errors.New("DoQ must not use port 53")
	}

	return nil
}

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
