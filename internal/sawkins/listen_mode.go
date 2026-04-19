package sawkins

import (
	"net"

	"sawkins/internal/dnsclient"
)

// listenAddressForConfig returns the address the server binds for cfg: the ip_mode translation of a
// wildcard listen host followed by the host:port formatting. Startup and reload share it so a
// reload cannot compute an address that startup would not have bound (F-126).
func listenAddressForConfig(cfg *Config) string {
	return listenAddress(listenAddressForMode(cfg.Listen, cfg.ServerMode), cfg.Port)
}

// listenAddressForMode adjusts the configured listen host for the addressing mode. Only a wildcard
// address is translated between families; a specific address or a hostname is kept as configured, so
// an incompatible combination fails to bind instead of silently listening on all interfaces (F-85).
func listenAddressForMode(listen string, mode dnsclient.ServerMode) string {
	ip := net.ParseIP(unbracketedHost(listen))
	if ip == nil || !ip.IsUnspecified() {
		return listen
	}

	switch mode {
	case dnsclient.ServerIPv4:
		return "0.0.0.0"
	case dnsclient.ServerIPv6:
		return "::"
	case dnsclient.ServerIPv4First, dnsclient.ServerIPv6First, dnsclient.ServerMixed:
		return listen
	}

	return listen
}
