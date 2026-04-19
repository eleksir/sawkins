package dnswire

const (
	// ttlMSB is the most significant bit of a 32-bit TTL. RFC 2181 Section 8 requires a receiver to
	// treat a TTL with this bit set as if the entire value were zero.
	ttlMSB uint32 = 0x80000000
)

// parseTTL decodes a 32-bit TTL and applies the RFC 2181 Section 8 rule: a value with the most
// significant bit set is treated as zero. The result is non-negative.
func parseTTL(raw uint32) uint32 {
	if raw&ttlMSB != 0 {
		return 0
	}

	return raw
}
