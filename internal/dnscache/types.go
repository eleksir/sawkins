// Package dnscache provides a thread-safe DNS cache with sharded storage.
package dnscache

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type (
	// dnsRecord is a cached DNS record.
	dnsRecord struct {
		ExpiresAt time.Time
		Addresses []net.IP
		Negative  bool
		NxDomain  bool
		ServFail  bool
		NoData    bool
	}

	// cacheShard is a shard of the DNS cache.
	cacheShard struct {
		cache map[string]*dnsRecord
		index []string
		mu    sync.RWMutex
	}

	// Cache is a thread-safe DNS cache with sharded storage.
	Cache struct {
		stopChan    chan struct{}
		coarse      atomic.Pointer[time.Time]
		shards      []cacheShard
		config      Config
		wg          sync.WaitGroup
		shardMask   int
		closeOnce   sync.Once
		statsHits   atomic.Int64
		statsMiss   atomic.Int64
		statsWrites atomic.Int64
	}

	// Config holds DNS cache configuration.
	Config struct {
		Shards    int           // Number of cache shards.
		MaxLen    int           // Max entries across all shards; the per-shard bound is MaxLen/Shards.
		MinTTL    time.Duration // Minimum TTL.
		MaxTTL    time.Duration // Maximum TTL.
		NegTTL    time.Duration // Negative cache TTL.
		NoCleanup bool          // Disable background cleanup.
	}

	// Stats is a snapshot of cumulative cache counters.
	Stats struct {
		Hits   int64
		Misses int64
		Writes int64
	}
)

var (
	// ErrCacheMiss is returned when a host is not found in cache.
	ErrCacheMiss = errors.New("cache miss")
	// ErrNxDomain is returned when the domain does not exist.
	ErrNxDomain = errors.New("NXDOMAIN")
	// ErrServFail is returned when the DNS server failed to resolve.
	ErrServFail = errors.New("SERVFAIL")
	// ErrNoData is returned for a cached NODATA answer.
	ErrNoData = errors.New("NODATA")
)
