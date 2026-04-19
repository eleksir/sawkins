package dohresolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"sawkins/internal/dnswire"
	"sawkins/internal/dohtransport11"
	"sawkins/internal/dohtransport2"
	"sawkins/internal/dohtransport3"
	"sawkins/internal/log"
	"sawkins/internal/resolver"
)

var (
	// ErrAllSrvFailed reports that every configured DoH server failed.
	ErrAllSrvFailed = errors.New("all servers failed")
)

const (
	// DefaultTimeout is the default per-query timeout.
	DefaultTimeout = 2 * time.Second
	// DefaultMaxRetries is the default number of query attempts.
	DefaultMaxRetries = 3
	// maxDNSMessageSize bounds a DNS message per RFC 1035 Section 2.3.4 (2-octet length field).
	maxDNSMessageSize = 65535
	// defaultProbeTimeout bounds the one-time HTTP-version probe for an upstream.
	defaultProbeTimeout = 500 * time.Millisecond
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

	// Config configures the DNS-over-HTTPS resolver.
	Config struct {
		HTTPClient *http.Client
		// TLSConfig configures the default plugin path; it is ignored when HTTPClient is set.
		TLSConfig    *tls.Config
		Servers      []string
		Timeout      time.Duration
		MaxRetries   int
		GETPreferred bool
	}

	// Resolver resolves names over DNS-over-HTTPS.
	Resolver struct {
		httpClient   *http.Client
		selector     *selector
		servers      []string
		timeout      time.Duration
		probeTimeout time.Duration
		maxRetries   int
		getPref      bool
		serverIdx    atomic.Uint32
	}
)

// New builds a Resolver from cfg, applying defaults for unset values.
func New(cfg Config) (*Resolver, error) {
	if len(cfg.Servers) == 0 {
		return nil, errors.New("at least one DoH server is required")
	}

	for _, server := range cfg.Servers {
		if err := validateServerURL(server); err != nil {
			return nil, err
		}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}

	r := &Resolver{
		servers:    cfg.Servers,
		timeout:    timeout,
		maxRetries: maxRetries,
		getPref:    cfg.GETPreferred,
	}

	if cfg.HTTPClient != nil {
		r.httpClient = cfg.HTTPClient
	} else {
		// The default path probes the upstream once (HTTP/3, then HTTP/2, then HTTP/1.1)
		// and keeps that transport for the life of the resolver. The injected HTTPClient
		// seam remains for callers that need custom TLS, proxies, or tests.
		r.selector = newSelector(
			dohtransport3.New(dohtransport3.Options{TLSConfig: cfg.TLSConfig}),
			dohtransport2.New(dohtransport2.Options{TLSConfig: cfg.TLSConfig}),
			dohtransport11.New(dohtransport11.Options{TLSConfig: cfg.TLSConfig}),
		)
		r.probeTimeout = defaultProbeTimeout
	}

	return r, nil
}

// validateServerURL enforces RFC 8484 Section 5: DoH is used with the https URI scheme.
func validateServerURL(server string) error {
	u, err := url.Parse(server)
	if err != nil {
		return fmt.Errorf("invalid DoH server %q: %w", server, err)
	}

	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("invalid DoH server %q: scheme must be https", server)
	}

	if u.Host == "" {
		return fmt.Errorf("invalid DoH server %q: missing host", server)
	}

	return nil
}

// Resolve returns the addresses for hostname, retrying across servers.
func (r *Resolver) Resolve(ctx context.Context, hostname string) (Result, error) {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))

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

// buildQuery returns a DoH query. RFC 8484 Section 4.1 recommends Message ID 0 because a DoH
// response is matched to its request by the HTTP exchange, not by transaction ID.
func buildQuery(hostname string, qtype uint16) []byte {
	return dnswire.BuildQueryWithID(hostname, qtype, dnswire.FixedQueryID)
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

	var results [2]queryResult

	for i := range results {
		results[i] = <-ch
	}

	var (
		merged   Result
		errCount int
		lastErr  error
	)

	// Size the merged slices from the upper bound the two answers provide so the common
	// multi-record answer does not grow through append. Keep nil when both are empty.
	if n := len(results[0].result.A) + len(results[1].result.A); n > 0 {
		merged.A = make([]RecordEntry, 0, n)
	}

	if n := len(results[0].result.AAAA) + len(results[1].result.AAAA); n > 0 {
		merged.AAAA = make([]RecordEntry, 0, n)
	}

	if n := len(results[0].result.CNAMEs) + len(results[1].result.CNAMEs); n > 0 {
		merged.CNAMEs = make([]string, 0, n)
	}

	for _, qr := range results {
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

// doRequest sends req through the selected HTTP-version plugin or the injected HTTP client.
// The request context must already carry the per-query deadline; the caller owns its
// cancellation.
func (r *Resolver) doRequest(req *http.Request, server string) (*http.Response, error) {
	if r.selector != nil {
		return r.selector.do(req, server, r.probeTimeout)
	}

	return r.httpClient.Do(req)
}

func (r *Resolver) resolveQuery(ctx context.Context, server string, query []byte) (Result, error) {
	reqCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	var req *http.Request

	var err error

	if r.getPref {
		req, err = http.NewRequestWithContext(reqCtx, http.MethodGet, server, http.NoBody)
		if err != nil {
			return Result{}, fmt.Errorf("create request: %w", err)
		}

		req.URL.RawQuery = mergeDNSQuery(req.URL.Query(), query)
	} else {
		req, err = http.NewRequestWithContext(reqCtx, http.MethodPost, server, bytes.NewReader(query))
		if err != nil {
			return Result{}, fmt.Errorf("create request: %w", err)
		}

		req.Header.Set("Content-Type", "application/dns-message")
	}

	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "sawkins-dohresolver/1.0")

	resp, err := r.doRequest(req, server)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w (%w)", server, resolver.ErrUnreachable, err)
	}
	defer resp.Body.Close()

	// RFC 8484 Section 4.2.1: any 2xx status carries a valid DNS response, regardless of the DNS RCODE.
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return Result{}, fmt.Errorf("%s: status %d", server, resp.StatusCode)
	}

	contentType := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(contentType, "application/dns-message") {
		log.Warnf("unexpected Content-Type from %s: %s", server, contentType)
	}

	body, err := readBoundedBody(resp)
	if err != nil {
		return Result{}, fmt.Errorf("read response: %w", err)
	}

	if len(body) > maxDNSMessageSize {
		return Result{}, fmt.Errorf("%s: response exceeds %d bytes", server, maxDNSMessageSize)
	}

	if err := dnswire.ValidateResponse(query, body); err != nil {
		return Result{}, fmt.Errorf("%s: %w", server, err)
	}

	result, err := parseDNSResponse(body)
	if err != nil {
		return Result{}, err
	}

	return subtractAge(result, responseAge(resp.Header.Get("Age"))), nil
}

// readBoundedBody reads a DoH response body, bounding it to maxDNSMessageSize+1 so an oversized
// response stays detectable. A known Content-Length lets the read allocate exactly once at the
// response size instead of [io.ReadAll]'s growth buffer (RFC 8484 Section 6 caps the message at
// 65535 bytes); an unknown or compressed length falls back to the bounded copy.
func readBoundedBody(resp *http.Response) ([]byte, error) {
	if n := resp.ContentLength; n > 0 && n <= maxDNSMessageSize {
		body := make([]byte, n)

		if _, err := io.ReadFull(resp.Body, body); err != nil {
			return nil, err
		}

		return body, nil
	}

	return io.ReadAll(io.LimitReader(resp.Body, maxDNSMessageSize+1))
}

// mergeDNSQuery adds the RFC 8484 dns variable to the server's own query parameters, which may
// carry an operator token or similar (F-156).
func mergeDNSQuery(params url.Values, query []byte) string {
	params.Set("dns", base64.RawURLEncoding.EncodeToString(query))

	return params.Encode()
}

// Close releases the resolver's idle HTTP connections.
func (r *Resolver) Close() error {
	if r.selector != nil {
		return r.selector.close()
	}

	if r.httpClient != nil {
		r.httpClient.CloseIdleConnections()
	}

	return nil
}

// Health probes the primary DoH server with one GET query.
func (r *Resolver) Health(ctx context.Context) error {
	if len(r.servers) == 0 {
		return errors.New("no servers configured")
	}

	server := r.servers[0]

	reqCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	req, err := newHealthRequest(reqCtx, server)
	if err != nil {
		return fmt.Errorf("create health request: %w", err)
	}

	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.doRequest(req, server)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	defer resp.Body.Close()

	// RFC 8484 Section 4.2.2: any 2xx status carries a valid DNS response.
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("health check: status %d", resp.StatusCode)
	}

	return nil
}

// newHealthRequest builds a DoH GET probe. RFC 8484 Section 4.1 requires the query in the `dns`
// parameter, so a DoH server can answer the probe (F-132).
func newHealthRequest(ctx context.Context, server string) (*http.Request, error) {
	parsed, err := url.Parse(server)
	if err != nil {
		return nil, err
	}

	params := parsed.Query()
	params.Set("dns", base64.RawURLEncoding.EncodeToString(buildQuery(".", dnswire.TypeA)))

	parsed.RawQuery = params.Encode()

	return http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), http.NoBody)
}

// Servers returns the configured DoH endpoints in chain order.
func (r *Resolver) Servers() []string {
	result := make([]string, len(r.servers))
	copy(result, r.servers)

	return result
}

// responseAge returns the Age header value in seconds, or 0 when absent or invalid.
func responseAge(value string) time.Duration {
	if value == "" {
		return 0
	}

	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil || seconds == 0 {
		return 0
	}

	// Saturate instead of overflowing: a negative duration would make subtractAge treat a large
	// Age value as "no age" and serve a stale answer (RFC 8484 Section 5.1).
	const maxAgeSeconds = uint64(math.MaxInt64) / uint64(time.Second)

	if seconds > maxAgeSeconds {
		return time.Duration(math.MaxInt64)
	}

	return time.Duration(seconds) * time.Second
}

// subtractAge reduces every record TTL by age, flooring at zero (RFC 8484 Section 5.1).
func subtractAge(result Result, age time.Duration) Result {
	if age <= 0 {
		return result
	}

	for i := range result.A {
		result.A[i].TTL = max(result.A[i].TTL-age, 0)
	}

	for i := range result.AAAA {
		result.AAAA[i].TTL = max(result.AAAA[i].TTL-age, 0)
	}

	return result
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
		// Extract the SOA TTL with a targeted authority-section scan instead of a full parse:
		// the NXDOMAIN branch returns before ParseDNSResponseFull, so NegativeTTL's full parse
		// would be the only work done for this response.
		ttl := time.Duration(0)

		if soa, err := dnswire.ExtractSOAFromNXDOMAIN(data); err == nil {
			ttl = time.Duration(min(soa.TTL, soa.Minimum)) * time.Second
		}

		return Result{}, &resolver.NegativeTTLError{
			Err: resolver.ErrNxDomain,
			TTL: ttl,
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

	// Size the result slices from the parsed counts so the common one- or two-record answer does
	// not grow through append. An empty section stays nil, matching the zero value callers saw
	// before the sizing was added.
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
		if ttl := dnswire.NegativeTTLFromResult(dnswireResult); ttl > 0 {
			return Result{}, &resolver.NegativeTTLError{Err: resolver.ErrNoData, TTL: ttl}
		}
	}

	return result, nil
}
