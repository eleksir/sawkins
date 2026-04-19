package main

import (
	"time"

	"sawkins/internal/dnsclient"
	"sawkins/internal/sawkins"
)

// resolverConfig derives the DNS client configuration from the server configuration. It keeps the
// two construction sites (startup and reload) in sync.
func resolverConfig(cfg *sawkins.Config, timeout time.Duration) dnsclient.Config {
	retries := 1
	if cfg.DNSMaxRetries != nil {
		retries = max(*cfg.DNSMaxRetries, 1)
	}

	return dnsclient.Config{
		ResolverOrder: cfg.ResolverOrder,
		DoHServers:    cfg.DoHServers,
		DoTServers:    cfg.DoTServers,
		DoQServers:    cfg.DoQServers,
		SPKIPins:      cfg.SPKIPins,
		StrictPrivacy: cfg.StrictPrivacy,
		DNSServers:    cfg.DNSServers,
		ResolveMode:   cfg.ResolveMode,
		DNSMode:       cfg.DNSMode,
		ServerMode:    cfg.ServerMode,
		Timeout:       timeout,
		MaxRetries:    retries,
		CacheSize:     cfg.CacheRecordsPerShard,
		CacheShards:   cfg.CacheShardsAmount,
		CacheMinTTL:   time.Duration(cfg.CacheMinTTL) * time.Second,
		CacheMaxTTL:   time.Duration(cfg.CacheMaxTTL) * time.Second,
		CacheNegTTL:   time.Duration(cfg.CacheNegTTL) * time.Second,
		Debug:         cfg.DNSDebug,
		SystemDNS:     cfg.UseSystemDNS,
	}
}
