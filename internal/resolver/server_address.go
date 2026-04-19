package resolver

import (
	"net"
	"strconv"
	"strings"
)

// FormatServerAddress returns a server address with defaultPort appended when server omits a port.
// A bare IPv6 literal is bracketed so the result splits with [net.SplitHostPort]; an address that
// already carries a port is returned unchanged. DoT, DoQ, and plain DNS share it so the same class
// of address bug cannot be fixed on one transport and left on another (F-33, F-129).
func FormatServerAddress(server string, defaultPort int) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}

	// A bare host or IPv6 literal (with or without brackets) has no port; add the default one.
	host := strings.TrimSuffix(strings.TrimPrefix(server, "["), "]")

	return net.JoinHostPort(host, strconv.Itoa(defaultPort))
}
