package sawkins

import (
	"time"

	"sawkins/internal/dnsclient"
)

// SOCKS5 protocol constants.
const (
	ProtocolVersion              uint8 = 0x05
	MethodNoAuth                 uint8 = 0x00
	MethodGSSAPI                 uint8 = 0x01
	MethodUsernamePassword       uint8 = 0x02
	MethodIANAAssignedMin        uint8 = 0x03 // IANA Assigned Methods (0x03-0x7F).
	MethodIANAAssignedMax        uint8 = 0x7F
	MethodReservedMin            uint8 = 0x80 // Reserved for Private Methods (0x80-0xFE).
	MethodReservedMax            uint8 = 0xFE
	MethodNoAcceptable           uint8 = 0xFF
	CmdConnect                   uint8 = 0x01
	CmdBind                      uint8 = 0x02
	CmdUDPAssociate              uint8 = 0x03
	AddrTypeIPv4                 uint8 = 0x01
	AddrTypeDomain               uint8 = 0x03
	AddrTypeIPv6                 uint8 = 0x04
	ReplySuccess                 uint8 = 0x00
	ReplyGeneralFailure          uint8 = 0x01
	ReplyConnectionNotAllowed    uint8 = 0x02
	ReplyNetworkUnreachable      uint8 = 0x03
	ReplyHostUnreachable         uint8 = 0x04
	ReplyConnectionRefused       uint8 = 0x05
	ReplyTTLExpired              uint8 = 0x06
	ReplyCommandNotSupported     uint8 = 0x07
	ReplyAddressTypeNotSupported uint8 = 0x08

	// RFC 1928 Section 6: close connection within 10 seconds on failure.
	replyCloseTimeout = 10 // seconds.

	// RFC 1928 Section 7: reassembly timer must be no less than 5 seconds.
	fragReassemblyTimeout = 5 // seconds.

	portMin                   = 1
	portMax                   = 65535
	defaultPort               = 1080
	defaultResolveTimeout     = 2 // seconds (kept as is, reduced retries from 3 to 2 for better latency).
	defaultConnectTimeout     = 10
	defaultBindTimeout        = 60 // seconds, reasonable for FTP active mode.
	defaultCacheRecords       = 10000
	defaultCacheShardsNum     = 16
	defaultMinTTL             = 60
	defaultMaxTTL             = 3600
	defaultNegTTL             = 60
	defaultIPResolve          = "ipv4-first"
	defaultIPDNS              = "mixed"
	defaultIPMode             = "ipv4-first"
	maxReassemblySize         = 65535 // bytes: max UDP reassembly size
	defaultIdleTimeout        = 900   // seconds (15 minutes).
	defaultDrainTimeout       = 30    // seconds.
	drainPollInterval         = 25 * time.Millisecond
	defaultDNSRetries         = 2  // reduced from 3 to improve initial connection latency (with exponential backoff).
	defaultFragmentWorkers    = 2  // fragment processing goroutines.
	defaultForwardWorkers     = 64 // forwarder I/O goroutines.
	defaultFragmentQueueDepth = 4096
	defaultForwardQueueDepth  = 1024
	maxConnectionBacklog      = 65535
	maxCacheRecordsPerShard   = 1_000_000
	maxRelayBufferSizeKB      = 1024
	maxWorkerCount            = 256
	maxQueueDepth             = 65536
)

var (
	defaultResolverOrder = []string{"doh", "dot", "doq", "dns", "system"}
	validResolverNames   = map[string]bool{
		"doh":    true,
		"dot":    true,
		"doq":    true,
		"dns":    true,
		"system": true,
	}
	validLogLevels = map[string]bool{
		"debug": true,
		"info":  true,
		"warn":  true,
		"error": true,
	}
	validResolveModes = map[string]bool{
		"ipv4":       true,
		"ipv6":       true,
		"ipv4-first": true,
		"ipv6-first": true,
	}
	validDNSModes = map[string]bool{
		"ipv4":  true,
		"ipv6":  true,
		"mixed": true,
	}
	validServerModes = map[string]bool{
		"ipv4":       true,
		"ipv6":       true,
		"ipv4-first": true,
		"ipv6-first": true,
		"mixed":      true,
	}
)

// ResolveModeFromString converts string to ResolveMode.
func ResolveModeFromString(s string) dnsclient.ResolveMode {
	switch s {
	case "ipv4":
		return dnsclient.ResolveIPv4
	case "ipv6":
		return dnsclient.ResolveIPv6
	case "ipv4-first":
		return dnsclient.ResolveIPv4First
	case "ipv6-first":
		return dnsclient.ResolveIPv6First
	default:
		return dnsclient.ResolveIPv4First
	}
}

// DNSModeFromString converts string to DNSMode.
func DNSModeFromString(s string) dnsclient.DNSMode {
	switch s {
	case "ipv4":
		return dnsclient.DNSIPv4
	case "ipv6":
		return dnsclient.DNSIPv6
	case "mixed":
		return dnsclient.DNSMixed
	default:
		return dnsclient.DNSMixed
	}
}

// ServerModeFromString converts string to ServerMode.
func ServerModeFromString(s string) dnsclient.ServerMode {
	switch s {
	case "ipv4":
		return dnsclient.ServerIPv4
	case "ipv6":
		return dnsclient.ServerIPv6
	case "ipv4-first":
		return dnsclient.ServerIPv4First
	case "ipv6-first":
		return dnsclient.ServerIPv6First
	case "mixed":
		return dnsclient.ServerMixed
	default:
		return dnsclient.ServerIPv4First
	}
}

func getFragmentWorkerCount(config *Config) int {
	if config != nil && config.FragmentWorkers > 0 {
		return config.FragmentWorkers
	}

	return defaultFragmentWorkers
}

func getForwardWorkerCount(config *Config) int {
	if config != nil && config.ForwardWorkers > 0 {
		return config.ForwardWorkers
	}

	return defaultForwardWorkers
}

func getFragmentQueueDepth(config *Config) int {
	if config != nil && config.FragmentQueueDepth > 0 {
		return config.FragmentQueueDepth
	}

	return defaultFragmentQueueDepth
}

func getForwardQueueDepth(config *Config) int {
	if config != nil && config.ForwardQueueDepth > 0 {
		return config.ForwardQueueDepth
	}

	return defaultForwardQueueDepth
}
