package dnscache

import (
	"net"
	"strings"
	"time"
)

const (
	// evictBatchDivisor is the fraction of a full shard reclaimed by one write-path eviction.
	evictBatchDivisor = 8
	// coarseClockInterval is how often the cleanup worker refreshes the shared clock snapshot.
	coarseClockInterval = time.Second
	// coarseClockMargin is the headroom required before the snapshot is trusted for expiry.
	coarseClockMargin = 2 * coarseClockInterval
)

// New returns an empty cache with the given configuration.
func New(cfg Config) *Cache {
	if cfg.Shards <= 0 {
		cfg.Shards = 16
	}

	if cfg.MaxLen < cfg.Shards {
		cfg.MaxLen = cfg.Shards
	}

	shardCount := cfg.Shards
	shardMask := -1
	// Mask indexing is valid only for a power-of-two shard count; otherwise shard() uses modulo.
	if shardCount&(shardCount-1) == 0 {
		shardMask = shardCount - 1
	}

	c := &Cache{
		shards:    make([]cacheShard, shardCount),
		shardMask: shardMask,
		config:    cfg,
		stopChan:  make(chan struct{}),
	}

	for i := range shardCount {
		c.shards[i].cache = make(map[string]*dnsRecord)
		c.shards[i].index = make([]string, 0, cfg.MaxLen/shardCount)
	}

	if !cfg.NoCleanup {
		c.refreshCoarseClock()

		c.wg.Add(1)

		go c.cleanupWorker()
	}

	return c
}

// shard returns the cache shard that owns host. The host must already be lowercased by the caller.
func (c *Cache) shard(host string) *cacheShard {
	hash := uint32(0)

	for i := range len(host) {
		hash = 31*hash + uint32(host[i])
	}

	// A power-of-two shard count takes the cheap mask; any other count needs the modulo.
	var shardIdx int

	if c.shardMask >= 0 {
		shardIdx = int(hash) & c.shardMask
	} else {
		shardIdx = int(hash) % len(c.shards)
	}

	return &c.shards[shardIdx]
}

// Get returns the cached addresses for host and any cached negative answer. The key is matched
// case-insensitively.
func (c *Cache) Get(host string) ([]net.IP, error) {
	return c.GetNormalized(strings.ToLower(host))
}

// GetNormalized is [Cache.Get] for a host the caller has already lowercased, which skips the
// case-folding scan. Passing a key that is not lowercase can create a second entry for the name.
func (c *Cache) GetNormalized(host string) ([]net.IP, error) {
	shard := c.shard(host)

	shard.mu.RLock()

	rec, ok := shard.cache[host]
	if ok && c.isLive(rec.ExpiresAt) {
		if rec.Negative {
			shard.mu.RUnlock()

			c.statsHits.Add(1)

			switch {
			case rec.NxDomain:
				return nil, ErrNxDomain
			case rec.ServFail:
				return nil, ErrServFail
			default:
				return nil, ErrNoData
			}
		}

		shard.mu.RUnlock()

		c.statsHits.Add(1)

		return rec.Addresses, nil
	}

	shard.mu.RUnlock()

	c.statsMiss.Add(1)

	return nil, ErrCacheMiss
}

// Set stores a positive answer for host and evicts the oldest entry when the shard is full.
func (c *Cache) Set(host string, ips []net.IP, ttl time.Duration) {
	if ttl <= 0 {
		return
	}

	c.SetNormalized(strings.ToLower(host), ips, ttl)
}

// SetNormalized is [Cache.Set] for a host the caller has already lowercased.
func (c *Cache) SetNormalized(host string, ips []net.IP, ttl time.Duration) {
	if ttl <= 0 {
		return
	}

	ttl = c.clampTTL(ttl, c.config.MinTTL, c.config.MaxTTL)

	shard := c.shard(host)

	shard.mu.Lock()

	shardCount := len(c.shards)

	if shardCount > 0 {
		maxLen := c.config.MaxLen / shardCount
		if len(shard.index) >= maxLen {
			// Reclaim a batch so the O(shard) scan is amortized over the following writes.
			c.cleanupShard(shard, evictionBound(maxLen))
		}
	}

	rec := &dnsRecord{
		Addresses: ips,
		ExpiresAt: time.Now().Add(ttl),
	}

	if _, exists := shard.cache[host]; !exists {
		shard.index = append(shard.index, host)
	}

	shard.cache[host] = rec

	shard.mu.Unlock()

	c.statsWrites.Add(1)
}

// SetNegative stores a negative answer for host, marked NXDOMAIN or SERVFAIL.
func (c *Cache) SetNegative(host string, nxdomain, servfail bool, ttl time.Duration) {
	if ttl <= 0 {
		return
	}

	c.SetNegativeNormalized(strings.ToLower(host), nxdomain, servfail, ttl)
}

// SetNegativeNormalized is [Cache.SetNegative] for a host the caller has already lowercased.
func (c *Cache) SetNegativeNormalized(host string, nxdomain, servfail bool, ttl time.Duration) {
	c.setNegative(host, dnsRecord{Negative: true, NxDomain: nxdomain, ServFail: servfail}, ttl)
}

// SetNoData stores a NODATA negative answer for host (RFC 2308 Section 5).
func (c *Cache) SetNoData(host string, ttl time.Duration) {
	if ttl <= 0 {
		return
	}

	c.SetNoDataNormalized(strings.ToLower(host), ttl)
}

// SetNoDataNormalized is [Cache.SetNoData] for a host the caller has already lowercased.
func (c *Cache) SetNoDataNormalized(host string, ttl time.Duration) {
	c.setNegative(host, dnsRecord{Negative: true, NoData: true}, ttl)
}

func (c *Cache) setNegative(host string, rec dnsRecord, ttl time.Duration) {
	if ttl <= 0 {
		return
	}

	// A negative TTL comes from the SOA record (RFC 2308 Section 5). Do not floor it: a short SOA
	// TTL must expire when the SOA says, not at the positive-record MinTTL. Cap it at NegTTL; a zero
	// cap (NegTTL disabled) means the answer must not be cached at all.
	ttl = c.clampTTL(ttl, 0, c.config.NegTTL)

	if ttl <= 0 {
		return
	}

	shard := c.shard(host)

	shard.mu.Lock()

	shardMaxLen := len(c.shards)
	if shardMaxLen > 0 {
		maxLen := c.config.MaxLen / shardMaxLen
		if len(shard.index) >= maxLen {
			c.cleanupShard(shard, evictionBound(maxLen))
		}
	}

	rec.ExpiresAt = time.Now().Add(ttl)

	if _, exists := shard.cache[host]; !exists {
		shard.index = append(shard.index, host)
	}

	shard.cache[host] = &rec

	shard.mu.Unlock()
}

func (c *Cache) clampTTL(ttl, ttlMin, ttlMax time.Duration) time.Duration {
	if ttl < ttlMin {
		ttl = ttlMin
	}

	if ttl > ttlMax {
		ttl = ttlMax
	}

	return ttl
}

// Len returns the number of records currently held across all shards.
func (c *Cache) Len() int {
	total := 0

	for i := range c.shards {
		c.shards[i].mu.RLock()

		total += len(c.shards[i].index)

		c.shards[i].mu.RUnlock()
	}

	return total
}

// Close stops the background cleanup worker and waits for it to exit.
func (c *Cache) Close() error {
	c.closeOnce.Do(func() {
		close(c.stopChan)
	})

	c.wg.Wait()
	// The worker stops refreshing the snapshot here; drop it so a Get after Close uses the exact
	// clock instead of a frozen one.
	c.coarse.Store(nil)

	return nil
}

// isLive reports whether expiresAt is in the future. The shared snapshot answers the common case
// without a clock read; a record within the margin (or a cache without a refresh worker) falls back
// to [time.Now]. If the worker is starved longer than the margin, the fast path is no longer bounded
// by real time; the cleanup worker owns the snapshot and clears it on Close.
func (c *Cache) isLive(expiresAt time.Time) bool {
	if coarse := c.coarse.Load(); coarse != nil && expiresAt.After(coarse.Add(coarseClockMargin)) {
		return true
	}

	return time.Now().Before(expiresAt)
}

// refreshCoarseClock publishes a snapshot for the read fast path.
func (c *Cache) refreshCoarseClock() {
	now := time.Now()
	c.coarse.Store(&now)
}

func (c *Cache) cleanupWorker() {
	defer c.wg.Done()

	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	clockTicker := time.NewTicker(coarseClockInterval)
	defer clockTicker.Stop()

	for {
		select {
		case <-c.stopChan:
			return

		case <-clockTicker.C:
			c.refreshCoarseClock()

		case <-ticker.C:
			c.asyncCleanup()
		}
	}
}

func (c *Cache) asyncCleanup() {
	for i := range c.shards {
		shard := &c.shards[i]

		shard.mu.Lock()
		// The periodic sweep only drops expired records; bounded eviction happens on the write path.
		c.cleanupShard(shard, -1)
		shard.mu.Unlock()
	}
}

// evictionBound returns the survivor count a full shard is compacted to. The gap to maxLen is the
// batch that amortizes the capacity scan.
func evictionBound(maxLen int) int {
	batch := max(maxLen/evictBatchDivisor, 1)

	return max(maxLen-batch, 0)
}

// cleanupShard removes expired records and, when bound is non-negative, evicts the oldest surviving
// records until the shard holds at most bound entries. Insertion order approximates LRU because
// updates do not move an existing host to the end of the index. A negative bound disables eviction
// (used by the periodic sweep); a zero bound evicts every existing record, which is required when a
// shard may hold exactly one record (F-53).
func (c *Cache) cleanupShard(shard *cacheShard, bound int) {
	now := time.Now()
	// Compact in place: the write cursor never passes the read cursor, so overwriting the prefix
	// while ranging is safe. Reusing the backing array preserves the spare capacity the next Set
	// needs, instead of allocating and regrowing the whole index on every capacity write.
	live := shard.index[:0]

	for _, host := range shard.index {
		rec, ok := shard.cache[host]

		if !ok {
			continue
		}

		if now.After(rec.ExpiresAt) {
			delete(shard.cache, host)

			continue
		}

		live = append(live, host)
	}

	if bound >= 0 && len(live) > bound {
		evict := len(live) - bound

		for _, host := range live[:evict] {
			delete(shard.cache, host)
		}

		// Shift the survivors to the front of the same array; reslicing from the front would drop
		// the capacity the incoming record needs.
		live = live[:copy(live, live[evict:])]
	}

	shard.index = live
}

// Stats returns cumulative hit, miss, and write counters.
func (c *Cache) Stats() Stats {
	return Stats{
		Hits:   c.statsHits.Load(),
		Misses: c.statsMiss.Load(),
		Writes: c.statsWrites.Load(),
	}
}

// Config returns the effective configuration the cache was constructed with.
func (c *Cache) Config() Config {
	return c.config
}
