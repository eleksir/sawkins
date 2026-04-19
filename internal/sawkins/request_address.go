package sawkins

import (
	"errors"
	"net"
	"strings"
)

type (
	// requestAddress holds the decoded address of a SOCKS5 request.
	requestAddress struct {
		addr net.Addr
		host string
		port int
	}
)

// Request address parsing errors. They are returned by parseRequestAddress for a buffer that is
// too short for the declared address type or carries an unsupported ATYP.
var (
	errShortRequest           = errors.New("request buffer too short for address type")
	errInvalidDomainLength    = errors.New("invalid domain length")
	errInvalidDomainName      = errors.New("invalid domain name")
	errUnsupportedAddressType = errors.New("unsupported address type")
)

// parseRequestAddress decodes the ATYP-specific address from a SOCKS5 request buffer. The buffer
// layout is the four-byte request header (VER, CMD, RSV, ATYP) followed by the address and port:
//
//   - IPv4 (ATYP 0x01): four address bytes at buf[4:8], two port bytes at buf[8:10].
//   - Domain (ATYP 0x03): length byte at buf[4], name at buf[5:5+n], two port bytes after it.
//   - IPv6 (ATYP 0x04): sixteen address bytes at buf[4:20], two port bytes at buf[20:22].
//
// It returns a [requestAddress] holding the host string (domain only), the numeric port, and a
// [net.Addr] for IP address types. A short buffer, an invalid domain length, or an unsupported
// ATYP yields an error.
func parseRequestAddress(atyp byte, buf []byte) (requestAddress, error) {
	switch atyp {
	case AddrTypeIPv4:
		if len(buf) < 10 {
			return requestAddress{}, errShortRequest
		}

		ip := net.IP(buf[4:8])

		port := int(buf[8])<<8 | int(buf[9])

		return requestAddress{addr: &net.TCPAddr{IP: ip, Port: port}, port: port}, nil

	case AddrTypeDomain:
		if len(buf) < 5 {
			return requestAddress{}, errShortRequest
		}

		domainLen := int(buf[4])
		if domainLen < 1 || domainLen > 255 {
			return requestAddress{}, errInvalidDomainLength
		}

		if len(buf) < 7+domainLen {
			return requestAddress{}, errShortRequest
		}

		host := string(buf[5 : 5+domainLen])

		if !validDomainName(host) {
			return requestAddress{}, errInvalidDomainName
		}

		port := int(buf[5+domainLen])<<8 | int(buf[5+domainLen+1])

		return requestAddress{host: host, port: port}, nil

	case AddrTypeIPv6:
		if len(buf) < 22 {
			return requestAddress{}, errShortRequest
		}

		ip := net.IP(buf[4:20])

		port := int(buf[20])<<8 | int(buf[21])

		return requestAddress{addr: &net.TCPAddr{IP: ip, Port: port}, port: port}, nil
	}

	return requestAddress{}, errUnsupportedAddressType
}

// validDomainName reports whether name has non-empty labels of at most 63 octets and an encoded
// length of at most 255 octets (RFC 1035 Sections 2.3.1 and 3.1).
func validDomainName(name string) bool {
	if name == "" {
		return false
	}

	total := 1 // Root terminator.

	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}

		total += 1 + len(label)
		if total > 255 {
			return false
		}
	}

	return true
}
