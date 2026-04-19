// Package sawkins provides a SOCKS5 proxy server.
package sawkins

import (
	"sawkins/internal/dnsclient"
)

type (
	// ACLDefault is the default policy when no rules match.
	ACLDefault string

	// Config holds the server configuration.
	Config struct {
		DNSMaxRetries        *int       `json:"dns_max_retries"`
		Listen               string     `json:"listen"`
		ACLDefault           ACLDefault `json:"acl_default"`
		Log                  string     `json:"log"`
		LogLevel             string     `json:"loglevel"`
		Username             string     `json:"username"`
		Password             string     `json:"password"`
		IPResolve            string     `json:"ip_resolve"`
		IPDNS                string     `json:"ip_dns"`
		IPMode               string     `json:"ip_mode"`
		AllowIPs             []string   `json:"allow_ips"`
		DenyIPs              []string   `json:"deny_ips"`
		DNSServers           []string   `json:"dns_resolvers"`
		DoHServers           []string   `json:"doh_resolvers"`
		DoTServers           []string   `json:"dot_resolvers"`
		DoQServers           []string   `json:"doq_resolvers"`
		SPKIPins             []string   `json:"spki_pins"`
		ResolverOrder        []string   `json:"resolver_order"`
		CacheRecordsPerShard int        `json:"cache_records_per_shard"`
		IdleTimeout          int        `json:"idle_timeout"`
		ResolveTimeout       int        `json:"resolve_timeout"`
		CacheShardsAmount    int        `json:"cache_shards_amount"`
		CacheMinTTL          int        `json:"cache_min_ttl"`
		CacheMaxTTL          int        `json:"cache_max_ttl"`
		CacheNegTTL          int        `json:"cache_neg_ttl"`
		ConnectTimeout       int        `json:"connect_timeout"`
		BindTimeout          int        `json:"bind_timeout"`
		ConnectionBacklog    int        `json:"backlog"`
		RelayBufferSize      int        `json:"relay_buffer_size"`
		DrainTimeout         int        `json:"drain_timeout"`
		KeepAliveInterval    int        `json:"keepalive_interval"`
		Port                 int        `json:"port"`
		ResolveMode          dnsclient.ResolveMode
		DNSMode              dnsclient.DNSMode
		ServerMode           dnsclient.ServerMode
		MaxConnections       int  `json:"max_connections"`
		FragmentWorkers      int  `json:"fragment_workers"`
		ForwardWorkers       int  `json:"forward_workers"`
		FragmentQueueDepth   int  `json:"fragment_queue_depth"`
		ForwardQueueDepth    int  `json:"forward_queue_depth"`
		EnableKeepAlive      bool `json:"enable_keepalive"`
		DNSDebug             bool `json:"dns_debug"`
		UseSystemDNS         bool `json:"use_system_dns"`
		StrictPrivacy        bool `json:"strict_privacy"`
	}
)

const (
	ACLAllow ACLDefault = "allow" // ACLAllow is the default policy allowing connections.
	ACLDeny  ACLDefault = "deny"  // ACLDeny is the policy denying connections by default.
)
