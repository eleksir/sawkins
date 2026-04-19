package sawkins

import (
	"net"
	"strconv"
)

// unbracketedHost removes one pair of IPv6 brackets from host, when present.
func unbracketedHost(host string) string {
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}

	return host
}

// sameListenEndpoint reports whether the configured listen address resolves to the endpoint the
// server already listens on. A hostname listen must not look changed on every reload (F-145).
func sameListenEndpoint(network, configured string, current net.Addr) bool {
	cur, ok := current.(*net.TCPAddr)
	if !ok {
		return configured == current.String()
	}

	resolved, err := net.ResolveTCPAddr(network, configured)
	if err != nil {
		return false
	}

	return resolved.Port == cur.Port && resolved.IP.Equal(cur.IP)
}

// listenAddress formats a listen host and port for [net.Listen]. A bare IPv6
// literal must be bracketed (":::1080" is rejected), and an already-bracketed
// host is normalized so it is not bracketed twice (F-63).
func listenAddress(host string, port int) string {
	return net.JoinHostPort(unbracketedHost(host), strconv.Itoa(port))
}
