package dnswire

import (
	"encoding/binary"
	"errors"
	"strings"
)

type (
	// CNAMEChain represents a complete CNAME resolution chain.
	CNAMEChain struct {
		OriginalName string
		FinalTarget  string
		Chain        []string
		Path         []RecordEntry
		Depth        int
	}
)

// CNAMEChainError represents errors during CNAME resolution.
var (
	ErrCNAMENotFound = errors.New("CNAME record not found")
	ErrCNAMELoop     = errors.New("CNAME loop detected - infinite recursion")
	ErrCNAMETooDeep  = errors.New("CNAME chain too deep - maximum depth exceeded")
)

// String returns a formatted representation of the CNAME chain.
func (c *CNAMEChain) String() string {
	if len(c.Chain) == 0 {
		return c.FinalTarget
	}

	parts := make([]string, len(c.Chain)+1)

	parts[0] = "Original: " + c.OriginalName

	for i, name := range c.Chain {
		parts[i+1] = "  -> CNAME: " + name
	}

	if c.FinalTarget != "" {
		parts[len(c.Chain)] = "  -> Target: " + c.FinalTarget
	}

	return strings.Join(parts, "\n")
}

// ParseCNAMERecords parses CNAME records from DNS response data.
// Handles multiple CNAMEs in authority section as per RFC 2181 Section 4.
func ParseCNAMERecords(data []byte) ([]RecordEntry, error) {
	if len(data) < 12 {
		return nil, ErrTooShort
	}

	var records []RecordEntry

	offset := 12
	qdcount := int(binary.BigEndian.Uint16(data[4:6]))
	ancount := int(binary.BigEndian.Uint16(data[8:10]))

	// Skip question section.
	for range qdcount {
		if offset >= len(data) {
			break
		}

		if data[offset] == 0 {
			offset += 5
		} else {
			for offset < len(data) && data[offset] != 0 {
				offset++
			}

			offset += 5
		}
	}

	// Parse answer section - look for CNAME records (type 5).
	for range ancount {
		if offset+10 > len(data) {
			break
		}

		owner := ParseDomainName(data, offset)
		if !owner.OK {
			break
		}

		offset = owner.Next

		if offset+10 > len(data) {
			break
		}

		dnsType := binary.BigEndian.Uint16(data[offset : offset+2])

		// Check for CNAME (type 5) records.
		if dnsType == TypeCNAME {
			offset += 4 // TYPE + CLASS.

			ttl := parseTTL(binary.BigEndian.Uint32(data[offset : offset+4]))

			offset += 4 // TTL.

			rdlength := int(binary.BigEndian.Uint16(data[offset : offset+2]))

			offset += 2 // RDLENGTH.

			if offset+rdlength <= len(data) {
				cname := ParseDomainName(data, offset)
				if cname.OK && cname.Name != "" {
					records = append(records, RecordEntry{
						Name: cname.Name,
						Type: dnsType,
						TTL:  ttl,
					})
				}
			}
		} else {
			offset += 2 // TYPE + CLASS.

			offset += 4 // TTL.

			rdlength := int(binary.BigEndian.Uint16(data[offset : offset+2]))

			offset += 2        // RDLENGTH.
			offset += rdlength // Skip RDATA.
		}
	}

	return records, nil
}

// FollowCNAMEChain follows a CNAME chain to its canonical name.
// Per RFC 2181 Section 4 and 6.2:
//   - Maximum depth of 5 hops (conservative limit).
//   - Loop detection using visited set.
//   - Returns both final target and complete chain.
func FollowCNAMEChain(originalName string, cnameRecords []RecordEntry, maxDepth int) (*CNAMEChain, error) {
	if len(cnameRecords) == 0 {
		return &CNAMEChain{
			OriginalName: originalName,
			FinalTarget:  originalName, // No CNAMEs - return original.
			Chain:        nil,
		}, nil
	}

	chain := &CNAMEChain{
		OriginalName: originalName,
		Chain:        make([]string, 0, len(cnameRecords)),
		Path:         cnameRecords,
		Depth:        0,
	}

	visited := make(map[string]bool)
	current := cnameRecords[0].Name

	chain.Depth = 1

	// Track chain path.
	if len(cnameRecords) > 0 {
		chain.Chain = append(chain.Chain, cnameRecords[0].Name)
		visited[current] = true
	}

	// Follow additional CNAMEs if present in authority section.
	for i := 1; i < len(cnameRecords) && chain.Depth < maxDepth-1; i++ {
		current = cnameRecords[i].Name

		// Check for loop per RFC 2181 Section 6.2.
		if visited[current] {
			return nil, ErrCNAMELoop
		}

		visited[current] = true
		chain.Chain = append(chain.Chain, current)
		chain.Depth++
	}

	// If we hit max depth or no more CNAMEs, current is the final target.
	chain.FinalTarget = current

	return chain, nil
}

// ValidateCNAMEChain validates a CNAME chain for RFC 2181 compliance.
func ValidateCNAMEChain(cnameChain *CNAMEChain) error {
	if cnameChain == nil {
		return nil
	}

	if cnameChain.Depth > 5 {
		return ErrCNAMETooDeep
	}

	seen := make(map[string]bool)

	for _, name := range cnameChain.Chain {
		if seen[name] {
			return ErrCNAMELoop
		}

		seen[name] = true
	}

	return nil
}
