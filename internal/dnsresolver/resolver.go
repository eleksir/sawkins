package dnsresolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"sawkins/internal/dnswire"
	"sawkins/internal/resolver"
)

var (
	// ErrAllSrvFailed reports that every configured server failed.
	ErrAllSrvFailed = errors.New("all servers failed")
	// errCNAMELoop reports a CNAME chain that loops or exceeds maxCNAMEChain.
	errCNAMELoop = errors.New("CNAME chain too long or looping")
)

const (
	// DefaultTimeout is the default per-query timeout.
	DefaultTimeout = 2 * time.Second
	// DefaultMaxRetries is the default number of query attempts.
	DefaultMaxRetries = 3
	// DefaultPort is the DNS server port used when a server omits one.
	DefaultPort = 53
	// maxCNAMEChain bounds the CNAME restart loop (RFC 1034 Section 4.3.2).
	maxCNAMEChain = 8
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

	// Config configures the UDP/TCP resolver.
	Config struct {
		Servers    []string
		Timeout    time.Duration
		MaxRetries int
		UseTCP     bool
	}

	// Resolver resolves names over UDP or TCP.
	Resolver struct {
		servers    []string
		timeout    time.Duration
		maxRetries int
		useTCP     bool
		serverIdx  atomic.Uint32
	}
)

// New builds a Resolver from cfg, applying defaults for unset values.
func New(cfg Config) (*Resolver, error) {
	if len(cfg.Servers) == 0 {
		return nil, errors.New("at least one DNS server is required")
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}

	servers := make([]string, len(cfg.Servers))
	for i, s := range cfg.Servers {
		servers[i] = resolver.FormatServerAddress(s, DefaultPort)
	}

	return &Resolver{
		servers:    servers,
		timeout:    timeout,
		maxRetries: maxRetries,
		useTCP:     cfg.UseTCP,
	}, nil
}

// Resolve returns the addresses for hostname, retrying across servers.
func (r *Resolver) Resolve(ctx context.Context, hostname string) (Result, error) {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))

	select {
	case <-ctx.Done():
		return Result{}, ctx.Err()
	default:
	}

	var lastErr error

	nServers := len(r.servers)

	previousServer := ""

	for i := range r.maxRetries {
		serverIdx := int(r.serverIdx.Add(1) - 1)
		server := r.servers[serverIdx%nServers]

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
			return result, nil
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

// resolveHost follows a CNAME-only answer at the canonical name (RFC 1034 Section 4.3.2) and returns
// the merged result of the chain.
func (r *Resolver) resolveHost(ctx context.Context, server, hostname string) (Result, error) {
	current := hostname
	seen := []string{current}

	var merged Result

	for range maxCNAMEChain {
		result, err := r.resolveHostOnce(ctx, server, current)
		if err != nil {
			return Result{}, err
		}

		merged.A = append(merged.A, result.A...)
		merged.AAAA = append(merged.AAAA, result.AAAA...)

		for _, cname := range result.CNAMEs {
			if !slices.Contains(merged.CNAMEs, cname) {
				merged.CNAMEs = append(merged.CNAMEs, cname)
			}
		}

		if len(result.A)+len(result.AAAA) > 0 || len(result.CNAMEs) == 0 {
			return merged, nil
		}

		next := result.CNAMEs[len(result.CNAMEs)-1]
		if next == current || slices.Contains(seen, next) {
			return Result{}, errCNAMELoop
		}

		seen = append(seen, next)
		current = next
	}

	return Result{}, errCNAMELoop
}

func (r *Resolver) resolveHostOnce(ctx context.Context, server, hostname string) (Result, error) {
	type queryResult struct {
		err    error
		result Result
	}

	ch := make(chan queryResult, 2)

	go func() {
		query := dnswire.BuildQuery(hostname, dnswire.TypeA)

		res, err := r.resolveOne(ctx, server, query)

		ch <- queryResult{err: err, result: res}
	}()

	go func() {
		query := dnswire.BuildQuery(hostname, dnswire.TypeAAAA)

		res, err := r.resolveOne(ctx, server, query)

		ch <- queryResult{err: err, result: res}
	}()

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

// resolveOne sends query to server using the configured transport and retries over TCP when a UDP
// response is truncated (RFC 1035 Section 4.2.1, RFC 7766 Section 5).
func (r *Resolver) resolveOne(ctx context.Context, server string, query []byte) (Result, error) {
	if r.useTCP {
		return r.resolveTCP(ctx, server, query)
	}

	result, err := r.resolveUDP(ctx, server, query)
	if errors.Is(err, resolver.ErrTruncated) {
		return r.resolveTCP(ctx, server, query)
	}

	return result, err
}

func (r *Resolver) resolveUDP(ctx context.Context, server string, query []byte) (Result, error) {
	select {
	case <-ctx.Done():
		return Result{}, ctx.Err()
	default:
	}

	var d net.Dialer

	dialCtx, dialCancel := context.WithTimeout(ctx, r.timeout)
	defer dialCancel()

	conn, err := d.DialContext(dialCtx, "udp", server)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w (%w)", server, resolver.ErrUnreachable, err)
	}
	defer conn.Close()

	_, err = conn.Write(query)
	if err != nil {
		return Result{}, fmt.Errorf("write query: %w", err)
	}

	buf := make([]byte, 65535)

	// Close the connection on context cancellation so the blocking Read
	// returns immediately instead of waiting for the full timeout.
	readDone := make(chan struct{})

	defer close(readDone)

	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-readDone:
		}
	}()

	_ = conn.SetReadDeadline(time.Now().Add(r.timeout))

	n, err := conn.Read(buf)
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}

		var netErr net.Error

		if errors.As(err, &netErr) && netErr.Timeout() {
			return Result{}, fmt.Errorf("read response: %w", resolver.ErrTimeout)
		}

		return Result{}, fmt.Errorf("read response: %w", err)
	}

	response := buf[:n]
	if err := dnswire.ValidateResponse(query, response); err != nil {
		return Result{}, fmt.Errorf("%s: %w", server, err)
	}

	if response[2]&0x02 != 0 {
		return Result{}, resolver.ErrTruncated
	}

	return parseDNSResponse(response)
}

func (r *Resolver) resolveTCP(ctx context.Context, server string, query []byte) (Result, error) {
	var d net.Dialer

	tcpCtx, tcpCancel := context.WithTimeout(ctx, r.timeout)
	defer tcpCancel()

	conn, err := d.DialContext(tcpCtx, "tcp", server)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w (%w)", server, resolver.ErrUnreachable, err)
	}
	defer conn.Close()

	if err := conn.SetWriteDeadline(time.Now().Add(r.timeout)); err != nil {
		return Result{}, fmt.Errorf("set write deadline: %w", err)
	}

	dnsConn := dnswire.NewDNSTCPConn(conn)

	if err := dnsConn.Write(query); err != nil {
		return Result{}, fmt.Errorf("write query: %w", err)
	}

	if err := dnsConn.SetReadDeadline(time.Now().Add(r.timeout)); err != nil {
		return Result{}, fmt.Errorf("set deadline: %w", err)
	}

	response, err := dnsConn.Read(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("read response: %w", err)
	}

	if err := dnswire.ValidateResponse(query, response); err != nil {
		return Result{}, fmt.Errorf("%s: %w", server, err)
	}

	return parseDNSResponse(response)
}

// Close releases the resolver. It has no resources to release.
func (r *Resolver) Close() error {
	return nil
}

// Health reports nil; the resolver has no persistent connection to check.
func (r *Resolver) Health(ctx context.Context) error {
	if len(r.servers) == 0 {
		return errors.New("no servers configured")
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	server := r.servers[0]
	query := dnswire.BuildQuery(".", dnswire.TypeA)

	var d net.Dialer

	dialCtx, dialCancel := context.WithTimeout(ctx, r.timeout)
	defer dialCancel()

	conn, err := d.DialContext(dialCtx, "udp", server)
	if err != nil {
		return fmt.Errorf("health check: %w (%w)", err, resolver.ErrUnreachable)
	}
	defer conn.Close()

	_, err = conn.Write(query)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	buf := make([]byte, 65535)

	if err := conn.SetReadDeadline(time.Now().Add(r.timeout)); err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	_, err = conn.Read(buf)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		return fmt.Errorf("health check: %w", err)
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	return nil
}

// Servers returns the configured server addresses in chain order.
func (r *Resolver) Servers() []string {
	result := make([]string, len(r.servers))
	copy(result, r.servers)

	return result
}

func parseDNSResponse(data []byte) (Result, error) {
	if len(data) < 12 {
		return Result{}, errors.New("response too short")
	}

	// RFC 7766 Section 5: a truncated response must not be used; a stream transport cannot retry
	// over TCP, so it is an error.
	if data[2]&0x02 != 0 {
		return Result{}, resolver.ErrTruncated
	}

	rcode := data[3] & 0x0F
	switch rcode {
	case 0:
		// NOERROR, continue parsing.
	case 2:
		return Result{}, resolver.ErrServFail
	case 3:
		return Result{}, &resolver.NegativeTTLError{
			Err: resolver.ErrNxDomain,
			TTL: dnswire.NegativeTTL(data),
		}

	case 5:
		return Result{}, resolver.ErrRefused
	default:
		return Result{}, fmt.Errorf("unknown RCODE: %d", rcode)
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
