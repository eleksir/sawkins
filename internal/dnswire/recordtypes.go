package dnswire

// RecordType constants from RFC 1035 Section 3.2.2 and the IANA registry.
const (
	TypeA     uint16 = 1  // IPv4 address.
	TypeNS    uint16 = 2  // Name server.
	TypeMD    uint16 = 3  // Mail destination - obsolete but parseable.
	TypeMF    uint16 = 4  // Mail forwarder - obsolete but parseable.
	TypeCNAME uint16 = 5  // Canonical name alias (RFC 1035 Section 3.6.2).
	TypeSOA   uint16 = 6  // Start of authority zone (RFC 1035 Section 5.1).
	TypeMB    uint16 = 7  // Mailbox domain - experimental but parseable.
	TypeMG    uint16 = 8  // Mail group member - experimental.
	TypeMR    uint16 = 9  // Mail rename - experimental (RFC 1035).
	TypeNULL  uint16 = 10 // NULL RR - obsolete, experimental.
	TypeWKS   uint16 = 11 // Well known service - obsolete (RFC 1035 Section 4).
	TypePTR   uint16 = 12 // Domain pointer (RFC 1035 Section 3.7).
	TypeHINFO uint16 = 13 // Host info CPU/OS - obsolete (RFC 1035 Section 4.2).
	TypeMINFO uint16 = 14 // Mailbox info - obsolete (RFC 1035 Section 4.3).
	TypeMX    uint16 = 15 // Mail exchange (RFC 1035 Section 5.2).
	TypeTXT   uint16 = 16 // Text strings (RFC 1035 and RFC 974).
	TypeAAAA  uint16 = 28 // IPv6 address (RFC 3596 Section 2).
	TypeSRV   uint16 = 33 // Service location (RFC 2782).
	TypeNAPTR uint16 = 35 // Naming Authority Pointer (RFC 3403).

	TypeOPT    uint16 = 41 // EDNS OPT pseudo-RR (RFC 2671 and RFC 6891 Section 2.5).
	TypeDS     uint16 = 43 // Delegation Signer, DNSSEC (RFC 4034 Section 2).
	TypeDNSKEY uint16 = 48 // DNSSEC public key (RFC 4034 Section 3).
	TypeRRSIG  uint16 = 46 // DNSSEC RRSIG signature (RFC 4034).
	TypeNSEC   uint16 = 47 // Next Secure, denial of existence (RFC 4034 Section 4).

	TypeCAA   uint16 = 257 // DNS CAA record (RFC 8659).
	TypeSVCB  uint16 = 64  // Service binding (RFC 9460 Section 2).
	TypeHTTPS uint16 = 65  // HTTPS certificate selection (RFC 9460 Section 3).
)

// IsStandardType reports whether t is in the RFC 1035 standard range.
func IsStandardType(t uint16) bool {
	return t > 0 && t < 512 // Standard range from RFCs.
}

// IsReservedType reports whether t is reserved per RFC 6891.
func IsReservedType(t uint16) bool {
	return t == 254 || t == 255 // Reserved per RFC 6891 Appendix B Section C.3.
}

// IsPrivateUseType reports whether t is in the private-experimentation range.
func IsPrivateUseType(t uint16) bool {
	return t >= 250 && t <= 255 // IANA reserved for private experimentation.
}
