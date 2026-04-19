package sawkins

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"

	"sawkins/internal/log"

	"github.com/hjson/hjson-go"
)

var (
	// GlobalConfig holds the most recently loaded configuration.
	GlobalConfig = atomic.Pointer[Config]{}
)

// LoadConfig loads configuration from the specified HJSON/JSON file.
func LoadConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("unable to read config file: %w", err)
	}

	var cfg Config

	if err := parseConfig(data, &cfg); err != nil {
		return err
	}

	GlobalConfig.Store(&cfg)

	return nil
}

// parseConfig decodes and validates HJSON/JSON configuration bytes into cfg. It has no side effects,
// so the parser can be fuzzed without touching process-global state.
func parseConfig(data []byte, cfg *Config) error {
	var tmp map[string]any

	if err := hjson.Unmarshal(data, &tmp); err != nil {
		return fmt.Errorf("unable to parse config as HJSON: %w", err)
	}

	jsonData, err := json.Marshal(tmp)
	if err != nil {
		return fmt.Errorf("unable to re-encode config as JSON: %w", err)
	}

	// RFC 1928: Clear config first to reload idempotently (P4.T2: zero before Unmarshal).
	*cfg = Config{}

	if err := json.Unmarshal(jsonData, cfg); err != nil {
		return fmt.Errorf("unable to decode config: %w", err)
	}

	if cfg.Port == 0 {
		cfg.Port = defaultPort
		log.Warnf("Config option port is not set, fallback to %d", cfg.Port)
	}

	if cfg.Port < portMin || cfg.Port > portMax {
		return fmt.Errorf("config option port must be between %d and %d, got %d",
			portMin, portMax, cfg.Port)
	}

	if cfg.Listen == "" {
		cfg.Listen = "0.0.0.0"
	}

	if cfg.Log == "" {
		cfg.Log = "stderr"
	}

	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	} else if !validLogLevels[cfg.LogLevel] {
		return fmt.Errorf("loglevel must be one of debug, info, warn, error, got %q", cfg.LogLevel)
	}

	if cfg.IPResolve == "" {
		cfg.IPResolve = defaultIPResolve
	} else if !validResolveModes[cfg.IPResolve] {
		return fmt.Errorf("ip_resolve must be one of ipv4, ipv6, ipv4-first, ipv6-first, got %q", cfg.IPResolve)
	}

	if cfg.IPDNS == "" {
		cfg.IPDNS = defaultIPDNS
	} else if !validDNSModes[cfg.IPDNS] {
		return fmt.Errorf("ip_dns must be one of ipv4, ipv6, mixed, got %q", cfg.IPDNS)
	}

	if cfg.IPMode == "" {
		cfg.IPMode = defaultIPMode
	} else if !validServerModes[cfg.IPMode] {
		return fmt.Errorf("ip_mode must be one of ipv4, ipv6, ipv4-first, ipv6-first, mixed, got %q", cfg.IPMode)
	}

	cfg.ResolveMode = ResolveModeFromString(cfg.IPResolve)
	cfg.DNSMode = DNSModeFromString(cfg.IPDNS)
	cfg.ServerMode = ServerModeFromString(cfg.IPMode)

	if cfg.ResolveTimeout == 0 {
		cfg.ResolveTimeout = defaultResolveTimeout
	}

	if cfg.ResolveTimeout < 1 || cfg.ResolveTimeout > 30 {
		return fmt.Errorf("config option resolve_timeout must be between 1 and 30 seconds, got %d",
			cfg.ResolveTimeout)
	}

	if cfg.CacheRecordsPerShard <= 0 {
		cfg.CacheRecordsPerShard = defaultCacheRecords
	}

	if cfg.CacheRecordsPerShard > maxCacheRecordsPerShard {
		return fmt.Errorf("config option cache_records_per_shard must be at most %d, got %d",
			maxCacheRecordsPerShard, cfg.CacheRecordsPerShard)
	}

	if cfg.CacheShardsAmount <= 0 {
		cfg.CacheShardsAmount = defaultCacheShardsNum
	}

	if cfg.CacheShardsAmount < 1 || cfg.CacheShardsAmount > 256 {
		return fmt.Errorf("config option cache_shards_amount must be between 1 and 256, got %d",
			cfg.CacheShardsAmount)
	}

	if cfg.CacheMinTTL <= 0 {
		cfg.CacheMinTTL = defaultMinTTL
	}

	if cfg.CacheMaxTTL <= 0 {
		cfg.CacheMaxTTL = defaultMaxTTL
	}

	if cfg.CacheMinTTL > cfg.CacheMaxTTL {
		return fmt.Errorf("cache_min_ttl (%d) cannot be greater than cache_max_ttl (%d)",
			cfg.CacheMinTTL, cfg.CacheMaxTTL)
	}

	if cfg.CacheNegTTL <= 0 {
		cfg.CacheNegTTL = defaultNegTTL
	}

	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = defaultConnectTimeout
	}

	if cfg.ConnectTimeout < 1 || cfg.ConnectTimeout > 300 {
		return fmt.Errorf("connect_timeout must be between 1 and 300, got %d",
			cfg.ConnectTimeout)
	}

	if cfg.DNSMaxRetries == nil {
		defaultRetries := defaultDNSRetries

		cfg.DNSMaxRetries = &defaultRetries
	} else if *cfg.DNSMaxRetries < 0 || *cfg.DNSMaxRetries > 5 {
		return fmt.Errorf("dns_max_retries must be between 0 and 5, got %d",
			*cfg.DNSMaxRetries)
	}

	if cfg.ACLDefault == "" {
		cfg.ACLDefault = ACLAllow
	} else if cfg.ACLDefault != ACLAllow && cfg.ACLDefault != ACLDeny {
		return fmt.Errorf("acl_default must be %q or %q, got %q", ACLAllow, ACLDeny, cfg.ACLDefault)
	}

	// Validate the CIDR lists here, not only in NewACL: config testing (-t) and the reload path must
	// reject a configuration the server cannot start with (F-73).
	if err := validateCIDRList("allow_ips", cfg.AllowIPs); err != nil {
		return err
	}

	if err := validateCIDRList("deny_ips", cfg.DenyIPs); err != nil {
		return err
	}

	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}

	if cfg.IdleTimeout < 1 || cfg.IdleTimeout > 3600 {
		return fmt.Errorf("idle_timeout must be between 1 and 3600, got %d",
			cfg.IdleTimeout)
	}

	if cfg.BindTimeout == 0 {
		cfg.BindTimeout = defaultBindTimeout
	}

	if cfg.BindTimeout < 1 || cfg.BindTimeout > 300 {
		return fmt.Errorf("bind_timeout must be between 1 and 300, got %d",
			cfg.BindTimeout)
	}

	if cfg.ConnectionBacklog <= 0 {
		cfg.ConnectionBacklog = 128
		log.Debugf("Config option backlog not set, fallback to %d", cfg.ConnectionBacklog)
	}

	if cfg.ConnectionBacklog > maxConnectionBacklog {
		cfg.ConnectionBacklog = maxConnectionBacklog
		log.Debugf("backlog capped to max (%d)", cfg.ConnectionBacklog)
	}

	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = defaultDrainTimeout
	}

	if cfg.DrainTimeout > 120 {
		cfg.DrainTimeout = 120

		log.Warnf("drain_timeout capped to 120s")
	}

	if cfg.RelayBufferSize <= 0 {
		cfg.RelayBufferSize = 128
	}

	if cfg.RelayBufferSize > maxRelayBufferSizeKB {
		return fmt.Errorf("config option relay_buffer_size must be at most %d KB, got %d",
			maxRelayBufferSizeKB, cfg.RelayBufferSize)
	}

	if cfg.FragmentWorkers <= 0 {
		cfg.FragmentWorkers = defaultFragmentWorkers
	}

	if cfg.ForwardWorkers <= 0 {
		cfg.ForwardWorkers = defaultForwardWorkers
	}

	if cfg.FragmentWorkers > maxWorkerCount {
		return fmt.Errorf("config option fragment_workers must be at most %d, got %d",
			maxWorkerCount, cfg.FragmentWorkers)
	}

	if cfg.ForwardWorkers > maxWorkerCount {
		return fmt.Errorf("config option forward_workers must be at most %d, got %d",
			maxWorkerCount, cfg.ForwardWorkers)
	}

	if cfg.FragmentQueueDepth <= 0 {
		cfg.FragmentQueueDepth = defaultFragmentQueueDepth
	}

	if cfg.ForwardQueueDepth <= 0 {
		cfg.ForwardQueueDepth = defaultForwardQueueDepth
	}

	if cfg.FragmentQueueDepth > maxQueueDepth {
		return fmt.Errorf("config option fragment_queue_depth must be at most %d, got %d",
			maxQueueDepth, cfg.FragmentQueueDepth)
	}

	if cfg.ForwardQueueDepth > maxQueueDepth {
		return fmt.Errorf("config option forward_queue_depth must be at most %d, got %d",
			maxQueueDepth, cfg.ForwardQueueDepth)
	}

	if cfg.KeepAliveInterval < 0 || cfg.KeepAliveInterval > 3600 {
		return fmt.Errorf("keepalive_interval must be between 0 and 3600, got %d",
			cfg.KeepAliveInterval)
	}

	if len(cfg.ResolverOrder) == 0 {
		cfg.ResolverOrder = defaultResolverOrder
	}

	for _, r := range cfg.ResolverOrder {
		if !validResolverNames[r] {
			return fmt.Errorf("invalid resolver name %q, valid names: doh, dot, doq, dns, system", r)
		}
	}

	if cfg.MaxConnections < 0 {
		return fmt.Errorf("max_connections must be non-negative, got %d",
			cfg.MaxConnections)
	}

	return nil
}

// validateCIDRList rejects any non-empty entry that is not a CIDR, naming the configuration option so
// the operator knows which list to fix. Empty entries are ignored, matching NewACL.
func validateCIDRList(option string, cidrs []string) error {
	for _, cidr := range cidrs {
		trimmed := strings.TrimSpace(cidr)
		if trimmed == "" {
			continue
		}

		if _, _, err := net.ParseCIDR(trimmed); err != nil {
			return fmt.Errorf("config option %s contains an invalid CIDR %q: %w", option, cidr, err)
		}
	}

	return nil
}
