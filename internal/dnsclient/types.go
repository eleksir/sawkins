package dnsclient

type (
	// ResolveMode controls DNS resolution result ordering and filtering.
	ResolveMode int

	// DNSMode controls DNS server address family selection.
	DNSMode int

	// ServerMode controls server-level addressing behavior.
	ServerMode int
)

const (
	// ResolveIPv4First returns IPv4 addresses before IPv6 addresses.
	ResolveIPv4First ResolveMode = 0
	// ResolveIPv6First returns IPv6 addresses before IPv4 addresses.
	ResolveIPv6First ResolveMode = 1
	// ResolveIPv4 returns only IPv4 addresses.
	ResolveIPv4 ResolveMode = 2
	// ResolveIPv6 returns only IPv6 addresses.
	ResolveIPv6 ResolveMode = 3

	// DNSMixed uses DNS servers of either family, round-robin.
	DNSMixed DNSMode = 0
	// DNSIPv4 uses only IPv4 DNS server addresses.
	DNSIPv4 DNSMode = 1
	// DNSIPv6 uses only IPv6 DNS server addresses.
	DNSIPv6 DNSMode = 2

	// ServerIPv4First listens on both families, favoring IPv4.
	ServerIPv4First ServerMode = 0
	// ServerIPv6First listens on both families, favoring IPv6.
	ServerIPv6First ServerMode = 1
	// ServerMixed listens on both families with no preference.
	ServerMixed ServerMode = 2
	// ServerIPv4 listens on IPv4 only and rejects IPv6 requests.
	ServerIPv4 ServerMode = 3
	// ServerIPv6 listens on IPv6 only and rejects IPv4 requests.
	ServerIPv6 ServerMode = 4
)
