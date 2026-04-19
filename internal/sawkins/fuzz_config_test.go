package sawkins

import (
	"testing"
	"time"

	"sawkins/internal/dnsclient"
)

// FuzzParseConfig asserts that configuration parsing never panics and that every accepted
// configuration satisfies the bounds documented in loadConfig.go and the README.
func FuzzParseConfig(f *testing.F) {
	f.Add([]byte("{}"))
	f.Add([]byte(`{"port":1080,"listen":"127.0.0.1","resolve_timeout":2}`))
	f.Add([]byte("{\n  port: 1080\n  cache_shards_amount: 4\n}"))
	f.Add([]byte("{"))
	f.Add([]byte(`{"port":70000}`))
	f.Add([]byte(`{"resolver_order":["doh","dns"]}`))
	f.Add([]byte(`{"cache_min_ttl":600,"cache_max_ttl":60}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var cfg Config

		start := time.Now()
		err := parseConfig(data, &cfg)
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Fatalf("parseConfig took %s for %d bytes", elapsed, len(data))
		}

		if err != nil {
			return
		}

		if cfg.Port < portMin || cfg.Port > portMax {
			t.Fatalf("accepted port %d outside [%d, %d]", cfg.Port, portMin, portMax)
		}

		if cfg.Listen == "" || cfg.Log == "" || cfg.LogLevel == "" {
			t.Fatalf("accepted empty default string: listen=%q log=%q loglevel=%q",
				cfg.Listen, cfg.Log, cfg.LogLevel)
		}

		if cfg.ResolveTimeout < 1 || cfg.ResolveTimeout > 30 {
			t.Fatalf("accepted resolve_timeout %d", cfg.ResolveTimeout)
		}

		if cfg.CacheRecordsPerShard < 1 || cfg.CacheRecordsPerShard > maxCacheRecordsPerShard {
			t.Fatalf("accepted cache_records_per_shard %d", cfg.CacheRecordsPerShard)
		}

		if cfg.CacheShardsAmount < 1 || cfg.CacheShardsAmount > 256 {
			t.Fatalf("accepted cache_shards_amount %d", cfg.CacheShardsAmount)
		}

		if cfg.CacheMinTTL <= 0 || cfg.CacheMaxTTL <= 0 || cfg.CacheMinTTL > cfg.CacheMaxTTL {
			t.Fatalf("accepted TTL bounds min=%d max=%d", cfg.CacheMinTTL, cfg.CacheMaxTTL)
		}

		if cfg.CacheNegTTL <= 0 {
			t.Fatalf("accepted cache_neg_ttl %d", cfg.CacheNegTTL)
		}

		if cfg.ConnectTimeout < 1 || cfg.ConnectTimeout > 300 {
			t.Fatalf("accepted connect_timeout %d", cfg.ConnectTimeout)
		}

		if cfg.DNSMaxRetries == nil || *cfg.DNSMaxRetries < 0 || *cfg.DNSMaxRetries > 5 {
			t.Fatalf("accepted dns_max_retries %v", cfg.DNSMaxRetries)
		}

		if cfg.ACLDefault != ACLAllow && cfg.ACLDefault != ACLDeny {
			t.Fatalf("accepted acl_default %q", cfg.ACLDefault)
		}

		if cfg.IdleTimeout < 1 || cfg.IdleTimeout > 3600 {
			t.Fatalf("accepted idle_timeout %d", cfg.IdleTimeout)
		}

		if cfg.BindTimeout < 1 || cfg.BindTimeout > 300 {
			t.Fatalf("accepted bind_timeout %d", cfg.BindTimeout)
		}

		if cfg.ConnectionBacklog < 1 || cfg.ConnectionBacklog > maxConnectionBacklog {
			t.Fatalf("accepted backlog %d", cfg.ConnectionBacklog)
		}

		if cfg.DrainTimeout < 1 || cfg.DrainTimeout > 120 {
			t.Fatalf("accepted drain_timeout %d", cfg.DrainTimeout)
		}

		if cfg.RelayBufferSize < 1 || cfg.RelayBufferSize > maxRelayBufferSizeKB {
			t.Fatalf("accepted relay_buffer_size %d", cfg.RelayBufferSize)
		}

		if cfg.FragmentWorkers < 1 || cfg.FragmentWorkers > maxWorkerCount {
			t.Fatalf("accepted fragment_workers %d", cfg.FragmentWorkers)
		}

		if cfg.ForwardWorkers < 1 || cfg.ForwardWorkers > maxWorkerCount {
			t.Fatalf("accepted forward_workers %d", cfg.ForwardWorkers)
		}

		if cfg.FragmentQueueDepth < 1 || cfg.FragmentQueueDepth > maxQueueDepth {
			t.Fatalf("accepted fragment_queue_depth %d", cfg.FragmentQueueDepth)
		}

		if cfg.ForwardQueueDepth < 1 || cfg.ForwardQueueDepth > maxQueueDepth {
			t.Fatalf("accepted forward_queue_depth %d", cfg.ForwardQueueDepth)
		}

		if cfg.KeepAliveInterval < 0 || cfg.KeepAliveInterval > 3600 {
			t.Fatalf("accepted keepalive_interval %d", cfg.KeepAliveInterval)
		}

		if len(cfg.ResolverOrder) == 0 {
			t.Fatal("accepted an empty resolver_order")
		}

		for _, name := range cfg.ResolverOrder {
			if !validResolverNames[name] {
				t.Fatalf("accepted resolver name %q", name)
			}
		}

		if cfg.MaxConnections < 0 {
			t.Fatalf("accepted max_connections %d", cfg.MaxConnections)
		}

		if cfg.ResolveMode < dnsclient.ResolveIPv4First || cfg.ResolveMode > dnsclient.ResolveIPv6 {
			t.Fatalf("accepted resolve mode %d", cfg.ResolveMode)
		}

		if cfg.DNSMode < dnsclient.DNSMixed || cfg.DNSMode > dnsclient.DNSIPv6 {
			t.Fatalf("accepted DNS mode %d", cfg.DNSMode)
		}

		if cfg.ServerMode < dnsclient.ServerIPv4First || cfg.ServerMode > dnsclient.ServerIPv6 {
			t.Fatalf("accepted server mode %d", cfg.ServerMode)
		}
	})
}
