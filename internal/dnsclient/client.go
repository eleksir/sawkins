// Package dnsclient provides a DNS resolver with caching and fallback chain support.
package dnsclient

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sawkins/internal/dnscache"
	"sawkins/internal/log"
	"sawkins/internal/resolver"
)

type (
	// Config configures the DNS client, its transports, and its cache.
	Config struct {
		ResolverOrder []string
		DoHServers    []string
		DoTServers    []string
		DoQServers    []string
		SPKIPins      []string
		DNSServers    []string
		ResolveMode   ResolveMode
		DNSMode       DNSMode
		ServerMode    ServerMode
		Timeout       time.Duration
		CacheSize     int           // Total records held across all cache shards.
		CacheShards   int           // Number of cache shards; 0 selects the default.
		CacheMinTTL   time.Duration // Floor applied to a positive record TTL.
		CacheMaxTTL   time.Duration // Ceiling applied to a record TTL.
		CacheNegTTL   time.Duration // TTL for cached negative answers.
		MaxRetries    int
		Debug         bool
		SystemDNS     bool
		StrictPrivacy bool
	}

	// Resolver resolves hostnames through a cache and a fallback chain.
	Resolver struct {
		composite resolver.Resolver
		Cache     *dnscache.Cache
		config    Config
		mu        sync.RWMutex
		debug     atomic.Bool
		closed    atomic.Bool
	}

	adapterWrapper struct {
		r ResolverAdapter
	}
)

const (
	// ResponseNoError is the NOERROR response code.
	ResponseNoError = 0
	// ResponseServFail is the SERVFAIL response code.
	ResponseServFail = 2
	// ResponseNxDomain is the NXDOMAIN response code.
	ResponseNxDomain = 3

	// DNSRecordTypeA is the A record type.
	DNSRecordTypeA = 1
	// DNSRecordTypeAAAA is the AAAA record type.
	DNSRecordTypeAAAA = 28
	// DNSRecordTypeCNAME is the CNAME record type.
	DNSRecordTypeCNAME = 5

	defaultTimeout     = 2 * time.Second
	defaultCacheSize   = 10000
	defaultCacheShards = 16
	defaultCacheMinTTL = 60 * time.Second
	maxCacheTTL        = 3600 * time.Second
	negCacheTTL        = 60 * time.Second
	defaultUnknownTTL  = 60 * time.Second
)

var (
	// ErrNXDomainCached reports a cached NXDOMAIN answer.
	ErrNXDomainCached = errors.New("NXDOMAIN (cached)")
	// ErrSERVFAILCached reports a cached SERVFAIL answer.
	ErrSERVFAILCached = errors.New("SERVFAIL (cached)")
	// ErrNXDomain reports a nonexistent domain.
	ErrNXDomain = errors.New("NXDOMAIN")
	// ErrSERVFAIL reports a server failure.
	ErrSERVFAIL = errors.New("SERVFAIL")
	// ErrNoAddresses reports a successful query with no addresses.
	ErrNoAddresses = errors.New("no addresses returned")
	// ErrAllServersFailed reports that every DNS server failed.
	ErrAllServersFailed = errors.New("all DNS servers failed")
)

// New builds a Resolver from cfg, applying defaults for unset values.
func New(cfg Config) (*Resolver, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}

	if cfg.CacheSize <= 0 {
		cfg.CacheSize = defaultCacheSize
	}

	if cfg.CacheShards <= 0 {
		cfg.CacheShards = defaultCacheShards
	}

	if cfg.CacheMinTTL <= 0 {
		cfg.CacheMinTTL = defaultCacheMinTTL
	}

	if cfg.CacheMaxTTL <= 0 {
		cfg.CacheMaxTTL = maxCacheTTL
	}

	if cfg.CacheNegTTL <= 0 {
		cfg.CacheNegTTL = negCacheTTL
	}

	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}

	var cache *dnscache.Cache

	if cfg.CacheSize > 0 {
		cache = dnscache.New(dnscache.Config{
			Shards: cfg.CacheShards,
			MaxLen: cfg.CacheSize,
			MinTTL: cfg.CacheMinTTL,
			MaxTTL: cfg.CacheMaxTTL,
			NegTTL: cfg.CacheNegTTL,
		})
	}

	composite, err := buildCompositeResolver(cfg)
	if err != nil {
		// The cache owns a cleanup goroutine and ticker; a failed construction must release them
		// instead of leaking one per reload (F-139).
		if cache != nil {
			if cerr := cache.Close(); cerr != nil {
				log.Warnf("failed to close DNS cache after resolver construction error: %v", cerr)
			}
		}

		return nil, err
	}

	r := &Resolver{
		config:    cfg,
		Cache:     cache,
		composite: composite,
		debug:     atomic.Bool{},
	}

	r.Debug(cfg.Debug)

	return r, nil
}

func buildCompositeResolver(cfg Config) (*resolver.Composite, error) {
	network := serverModeToNetwork(cfg.ServerMode)

	cfg.DoHServers = filterServersByFamily(cfg.DoHServers, cfg.DNSMode)
	cfg.DoTServers = filterServersByFamily(cfg.DoTServers, cfg.DNSMode)
	cfg.DoQServers = filterServersByFamily(cfg.DoQServers, cfg.DNSMode)
	cfg.DNSServers = filterServersByFamily(cfg.DNSServers, cfg.DNSMode)

	var resolvers []resolver.Entry

	var orderHasSystem, hasSystem bool

	for _, name := range cfg.ResolverOrder {
		if name == "system" {
			orderHasSystem = true
		}

		if cfg.StrictPrivacy && (name == "dns" || name == "system") {
			log.Warnf("strict_privacy: skipping cleartext resolver %q", name)

			continue
		}

		var factory func() resolver.Resolver

		switch name {
		case "doh":
			if len(cfg.DoHServers) > 0 {
				factory = func() resolver.Resolver {
					r, err := newDoHAdapter(cfg.DoHServers, cfg.Timeout, cfg.MaxRetries)
					if err != nil {
						log.Warnf("failed to create DoH resolver: %v", err)

						return nil
					}

					return &adapterWrapper{r: r}
				}
			}

		case "dot":
			if len(cfg.DoTServers) > 0 {
				factory = func() resolver.Resolver {
					r, err := newDoTAdapter(cfg.DoTServers, cfg.Timeout, cfg.MaxRetries, cfg.SPKIPins)
					if err != nil {
						log.Warnf("failed to create DoT resolver: %v", err)

						return nil
					}

					return &adapterWrapper{r: r}
				}
			}

		case "doq":
			if len(cfg.DoQServers) > 0 {
				factory = func() resolver.Resolver {
					r, err := newDoQAdapter(cfg.DoQServers, cfg.Timeout, cfg.MaxRetries, cfg.SPKIPins)
					if err != nil {
						log.Warnf("failed to create DoQ resolver: %v", err)

						return nil
					}

					return &adapterWrapper{r: r}
				}
			}

		case "dns":
			if len(cfg.DNSServers) > 0 {
				factory = func() resolver.Resolver {
					r, err := newDNSAdapter(cfg.DNSServers, cfg.Timeout, cfg.MaxRetries)
					if err != nil {
						log.Warnf("failed to create DNS resolver: %v", err)

						return nil
					}

					return &adapterWrapper{r: r}
				}
			}

		case "system":
			if cfg.SystemDNS {
				hasSystem = true

				factory = func() resolver.Resolver {
					r, err := newSystemAdapter(network, cfg.Timeout)
					if err != nil {
						log.Warnf("failed to create system resolver: %v", err)

						return nil
					}

					return &adapterWrapper{r: r}
				}
			}
		}

		if factory != nil {
			resolvers = append(resolvers, resolver.Entry{
				Name:    name,
				Factory: factory,
			})
		}
	}

	// use_system_dns is an independent fallback switch: honor it even when resolver_order omitted
	// "system" (F-83). Strict Privacy forbids the cleartext system resolver. The order entry is checked
	// so a "system" entry that strict privacy skipped does not warn twice.
	if cfg.SystemDNS && !hasSystem && !orderHasSystem {
		if cfg.StrictPrivacy {
			log.Warnf("strict_privacy: skipping cleartext resolver %q", "system")
		} else {
			resolvers = append(resolvers, resolver.Entry{
				Name: "system",
				Factory: func() resolver.Resolver {
					r, err := newSystemAdapter(network, cfg.Timeout)
					if err != nil {
						log.Warnf("failed to create system resolver: %v", err)

						return nil
					}

					return &adapterWrapper{r: r}
				},
			})
		}
	}

	if len(resolvers) == 0 {
		if cfg.StrictPrivacy {
			return nil, errors.New("strict_privacy requires at least one of doh, dot, or doq")
		}

		return nil, errors.New("no resolvers configured")
	}

	return resolver.New(resolver.Config{
		Resolvers: resolvers,
	})
}

func (w *adapterWrapper) Resolve(ctx context.Context, hostname string) (resolver.Result, error) {
	result, err := w.r.Resolve(ctx, hostname)
	if err != nil {
		return resolver.Result{}, err
	}

	return toResolverResult(result), nil
}

func (w *adapterWrapper) Close() error {
	return w.r.Close()
}

func (w *adapterWrapper) Health(ctx context.Context) error {
	return w.r.Health(ctx)
}

func toResolverResult(r LookupResult) resolver.Result {
	return resolver.Result{
		A:      convertToResolverEntries(r.A),
		AAAA:   convertToResolverEntries(r.AAAA),
		CNAMEs: r.CNAMEs,
	}
}

func convertToResolverEntries(entries []RecordEntry) []resolver.RecordEntry {
	if len(entries) == 0 {
		return nil
	}

	result := make([]resolver.RecordEntry, len(entries))
	for i, e := range entries {
		result[i] = resolver.RecordEntry{
			Addr: e.Addr,
			TTL:  e.TTL,
		}
	}

	return result
}

// Resolve returns the addresses for host, preferring the cache over the chain.
func (r *Resolver) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	if r.closed.Load() {
		return nil, resolver.ErrClosed
	}

	host = strings.ToLower(host)

	if r.Cache != nil {
		addrs, err := r.Cache.GetNormalized(host)
		if err == nil {
			filtered := r.filterIPs(addrs)

			if len(filtered) > 0 {
				if r.debugEnabled() {
					log.Debugf("DNS cache hit for %s", host)
				}

				return filtered, nil
			}
		} else if !errors.Is(err, dnscache.ErrCacheMiss) {
			if errors.Is(err, dnscache.ErrNxDomain) {
				return nil, ErrNXDomainCached
			}

			if errors.Is(err, dnscache.ErrNoData) {
				return nil, nil
			}

			return nil, ErrSERVFAILCached
		}
	}

	result, err := r.composite.Resolve(ctx, host)

	if r.debugEnabled() {
		log.Debugf("DNS resolve(%s) returned %v, err=%v", host, result, err)
	}

	if err != nil {
		if r.Cache != nil {
			if negative, ok := errors.AsType[*resolver.NegativeTTLError](err); ok {
				switch {
				case errors.Is(err, resolver.ErrNoData):
					if negative.TTL > 0 {
						r.Cache.SetNoDataNormalized(host, negative.TTL)
					}

					return nil, nil

				case negative.TTL > 0:
					r.Cache.SetNegativeNormalized(host, true, false, negative.TTL)
				}
			} else if errors.Is(err, resolver.ErrServFail) {
				r.Cache.SetNegativeNormalized(host, false, true, negCacheTTL)
			}
		}

		return nil, err
	}

	ips, ttl := resultToIPs(result)

	if r.Cache != nil && len(ips) > 0 && ttl > 0 {
		r.Cache.SetNormalized(host, ips, ttl)
	}

	filtered := r.filterIPs(ips)

	if r.debugEnabled() {
		log.Debugf("DNS resolved %s to %v (filtered=%v, ttl=%v)", host, ips, filtered, ttl)
	}

	return filtered, nil
}

func filterServersByFamily(servers []string, mode DNSMode) []string {
	if mode == DNSMixed || len(servers) == 0 {
		return servers
	}

	var filtered []string

	for _, s := range servers {
		host, _, err := net.SplitHostPort(s)
		if err != nil {
			host = s
		}

		ip := net.ParseIP(host)

		if ip == nil {
			log.Warnf("cannot filter hostname-based server %q by IP family, including as-is", s)

			filtered = append(filtered, s)

			continue
		}

		switch mode {
		case DNSIPv4:
			if ip.To4() != nil {
				filtered = append(filtered, s)
			}

		case DNSIPv6:
			if ip.To4() == nil {
				filtered = append(filtered, s)
			}

		case DNSMixed:
			// Unreachable: DNSMixed returns early above.
		}
	}

	if len(filtered) == 0 {
		log.Warnf("ip_dns filtered out all servers, using original list")

		return servers
	}

	return filtered
}

func (r *Resolver) debugEnabled() bool {
	return r.debug.Load()
}

func resultToIPs(result resolver.Result) ([]net.IP, time.Duration) {
	var ips []net.IP

	minTTL := maxCacheTTL
	found := false
	zeroTTL := false

	for _, entry := range result.A {
		ips = append(ips, entry.Addr)

		if entry.TTL <= 0 {
			zeroTTL = true

			continue
		}

		if !found || entry.TTL < minTTL {
			minTTL = entry.TTL
			found = true
		}
	}

	for _, entry := range result.AAAA {
		ips = append(ips, entry.Addr)

		if entry.TTL <= 0 {
			zeroTTL = true

			continue
		}

		if !found || entry.TTL < minTTL {
			minTTL = entry.TTL
			found = true
		}
	}

	// RFC 1035 Section 4.1.3: a zero TTL means the RR is usable only for the transaction in
	// progress and must not be cached. One zero TTL disables caching for the whole answer.
	if zeroTTL {
		return ips, 0
	}

	if !found {
		minTTL = defaultUnknownTTL
	}

	return ips, minTTL
}

func (r *Resolver) filterIPs(addrs []net.IP) []net.IP {
	if len(addrs) == 0 {
		return addrs
	}

	// Count the families first so the result is built with one allocation. The cache returns its
	// stored slice by reference, so the result must never alias the input.
	ipv4Count := 0

	for _, ip := range addrs {
		if ip.To4() != nil {
			ipv4Count++
		}
	}

	ipv6Count := len(addrs) - ipv4Count

	switch r.config.ResolveMode {
	case ResolveIPv4:
		return collectIPFamily(addrs, true, ipv4Count, 0)

	case ResolveIPv6:
		return collectIPFamily(addrs, false, ipv6Count, 0)

	case ResolveIPv4First:
		return collectIPFamily(addrs, true, ipv4Count, ipv6Count)

	case ResolveIPv6First:
		return collectIPFamily(addrs, false, ipv6Count, ipv4Count)
	}

	return addrs
}

// collectIPFamily copies the first family in input order, then the second family, into one
// exact-size slice. A zero secondCount omits the second family (single-family mode).
func collectIPFamily(addrs []net.IP, firstIsV4 bool, firstCount, secondCount int) []net.IP {
	total := firstCount + secondCount
	if total == 0 {
		return nil
	}

	out := make([]net.IP, 0, total)

	for _, ip := range addrs {
		if (ip.To4() != nil) == firstIsV4 {
			out = append(out, ip)
		}
	}

	if secondCount == 0 {
		return out
	}

	for _, ip := range addrs {
		if (ip.To4() != nil) != firstIsV4 {
			out = append(out, ip)
		}
	}

	return out
}

// Close releases the cache and every resolver in the chain. It is idempotent, and every later
// Resolve returns [resolver.ErrClosed], including a cache hit (F-133).
func (r *Resolver) Close() error {
	if !r.closed.CompareAndSwap(false, true) {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	var errs []error

	if r.composite != nil {
		if err := r.composite.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if r.Cache != nil {
		r.Cache.Close()
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	return nil
}

// Debug enables or disables debug logging.
func (r *Resolver) Debug(enabled bool) {
	r.debug.Store(enabled)
}

// Timeout returns the per-attempt timeout the resolver was built with.
func (r *Resolver) Timeout() time.Duration {
	return r.config.Timeout
}

// ResolveWithoutContext resolves hostname without context (backward compatibility).
func (r *Resolver) ResolveWithoutContext(host string) ([]net.IP, error) {
	return r.Resolve(context.Background(), host)
}
