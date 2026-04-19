package sawkins

import (
	"net"
)

// clientIPAllowed reports whether a UDP datagram's source IP matches the IP recorded for the
// association. RFC 1928 Section 7 (S5-030) requires the relay to drop datagrams from any other
// source IP, including fragmented ones. A nil address is never allowed.
func clientIPAllowed(addr *net.UDPAddr, expected net.IP) bool {
	if addr == nil || addr.IP == nil {
		return false
	}

	return addr.IP.Equal(expected)
}
