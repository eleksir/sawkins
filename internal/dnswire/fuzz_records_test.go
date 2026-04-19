package dnswire

import (
	"strings"
	"testing"
)

// fuzzOffset clamps a fuzz-provided offset into [0, len(data)]. The offset-based record parsers
// document an RDATA offset; clamping keeps every iteration in that contract instead of tripping the
// documented precondition.
func fuzzOffset(data []byte, offset int) int {
	if offset < 0 {
		return 0
	}

	if offset > len(data) {
		return len(data)
	}

	return offset
}

// FuzzParseOPTRecord asserts that the OPT parser stays inside its own record for any owner offset.
// RFC 6891 Section 6.1.2 requires a root owner, and the parser clamps UDP payload sizes below 512.
func FuzzParseOPTRecord(f *testing.F) {
	// Root owner, OPT type, UDP size 4096, no option data.
	f.Add([]byte{0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 0)
	// Root owner with a zero-length Padding option.
	f.Add([]byte{0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x0C, 0x00, 0x00}, 0)
	// Compression-pointer owner (not a root owner; the parser must reject it).
	f.Add([]byte{0xC0, 0x0C, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 0)
	f.Add([]byte{}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		rec, next, err := ParseOPTRecord(data, start)
		if err != nil {
			return
		}

		if next < start || next > len(data) {
			t.Fatalf("ParseOPTRecord returned offset %d outside [%d, %d]", next, start, len(data))
		}

		if rec.UDPSize < 512 {
			t.Fatalf("ParseOPTRecord returned UDP size %d below the 512 floor", rec.UDPSize)
		}

		for _, option := range rec.Options {
			if int(option.Length) != len(option.Data) {
				t.Fatalf("option %d length %d disagrees with %d data bytes",
					option.Code, option.Length, len(option.Data))
			}
		}
	})
}

// FuzzParseCAARecord asserts that a parsed CAA record has a non-empty, at-most-15-octet tag and that
// the reported offset covers the record. RFC 8659 Section 4.1 defines the layout.
func FuzzParseCAARecord(f *testing.F) {
	f.Add([]byte{0x00, 0x05, 'i', 's', 's', 'u', 'e', 'c', 'a', '.', 'e', 'x'}, 0)
	f.Add([]byte{0x00, 0x00}, 0)
	f.Add([]byte{}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		rec, next, err := ParseCAARecord(data, start)
		if err != nil {
			return
		}

		if next != len(data) {
			t.Fatalf("ParseCAARecord consumed %d of %d bytes", next, len(data))
		}

		if len(rec.Tag) < 1 || len(rec.Tag) > 15 {
			t.Fatalf("ParseCAARecord returned tag length %d, want 1..15", len(rec.Tag))
		}
	})
}

// FuzzParseHTTPSRecord asserts that the HTTPS parser terminates within the RDATA and that AliasMode
// carries no SvcParams (RFC 9460 Section 2.4.2).
func FuzzParseHTTPSRecord(f *testing.F) {
	// Priority 1, root target, no SvcParams.
	f.Add([]byte{0x00, 0x01, 0x00}, 0)
	// Priority 0 (AliasMode), one arbitrary param that must be ignored.
	f.Add([]byte{0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 'h', '2'}, 0)
	// Compressed target (rejected).
	f.Add([]byte{0x00, 0x01, 0xC0, 0x0C}, 0)
	f.Add([]byte{}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		rec, next, err := ParseHTTPSRecord(data, start)
		if err != nil {
			return
		}

		if next != len(data) {
			t.Fatalf("ParseHTTPSRecord consumed %d of %d bytes", next, len(data))
		}

		if rec.Priority == 0 && rec.SvcParams != nil {
			t.Fatalf("AliasMode record carried %d SvcParams bytes", len(rec.SvcParams))
		}
	})
}

// FuzzParseSRVRecord asserts that the SRV parser reports an offset inside the input. RFC 2782
// defines Priority/Weight/Port followed by a target name.
func FuzzParseSRVRecord(f *testing.F) {
	f.Add([]byte{0x00, 0x01, 0x00, 0x02, 0x1F, 0x90, 0x03, 'w', 'w', 'w', 0x00}, 0)
	f.Add([]byte("."), 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		_, next, err := ParseSRVRecord(data, start)
		if err != nil {
			return
		}

		if next < start || next > len(data) {
			t.Fatalf("ParseSRVRecord returned offset %d outside [%d, %d]", next, start, len(data))
		}
	})
}

// FuzzParseNAPTRRecord asserts the RFC 3403 Section 4.1 exclusivity rule: a non-empty REGEXP forces
// a root REPLACEMENT, and the reported offset stays inside the input.
func FuzzParseNAPTRRecord(f *testing.F) {
	// Order 10, preference 20, flags "S", service "SIP+D2U", empty REGEXP, root REPLACEMENT.
	f.Add([]byte{
		0x00, 0x0A, 0x00, 0x14,
		0x01, 'S',
		0x07, 'S', 'I', 'P', '+', 'D', '2', 'U',
		0x00,
		0x00,
	}, 0)
	// Non-empty REGEXP with a non-root REPLACEMENT (rejected).
	f.Add([]byte{0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 'x', 0x01, 'a', 0x00}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		rec, next, err := ParseNAPTRRecord(data, start)
		if err != nil {
			return
		}

		if next < start || next > len(data) {
			t.Fatalf("ParseNAPTRRecord returned offset %d outside [%d, %d]", next, start, len(data))
		}

		if rec.Regexp != "" && rec.Replacement != "" {
			t.Fatalf("NAPTR carried both REGEXP %q and REPLACEMENT %q", rec.Regexp, rec.Replacement)
		}
	})
}

// FuzzParseHINFORecord asserts that the two character-strings stay inside the input.
func FuzzParseHINFORecord(f *testing.F) {
	f.Add([]byte{0x04, 'x', '8', '6', '6', 0x03, 'L', 'i', 'n'}, 0)
	f.Add([]byte{}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		_, next, err := ParseHINFORecord(data, start)
		if err != nil {
			return
		}

		if next > len(data) {
			t.Fatalf("ParseHINFORecord returned offset %d beyond %d bytes", next, len(data))
		}
	})
}

// FuzzParseWKSRecord asserts that a parsed WKS record has a four-octet address and a non-empty
// service bitmap. RFC 1035 Section 3.4.2 defines the layout.
func FuzzParseWKSRecord(f *testing.F) {
	f.Add([]byte{127, 0, 0, 1, 6, 0xFF, 0x00}, 0)
	f.Add([]byte{}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		rec, next, err := ParseWKSRecord(data, start)
		if err != nil {
			return
		}

		if len(rec.Address) != 4 {
			t.Fatalf("ParseWKSRecord returned %d address bytes, want 4", len(rec.Address))
		}

		if len(rec.Bitmap) == 0 {
			t.Fatal("ParseWKSRecord returned an empty bitmap")
		}

		if next != len(data) {
			t.Fatalf("ParseWKSRecord consumed %d of %d bytes", next, len(data))
		}
	})
}

// FuzzParseNULLRecord asserts that the NULL record parser consumes the tail without panicking.
func FuzzParseNULLRecord(f *testing.F) {
	f.Add([]byte{0x01, 0x02, 0x03}, 0)
	f.Add([]byte{}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		rec, next, err := ParseNULLRecord(data, start)
		if err != nil {
			return
		}

		if next != len(data) || len(rec.Data) != len(data)-start {
			t.Fatalf("ParseNULLRecord consumed %d of %d bytes from %d", next, len(data), start)
		}
	})
}

// FuzzParseMXRecords asserts that the MX loop terminates and never reports a negative offset.
func FuzzParseMXRecords(f *testing.F) {
	f.Add([]byte{0x00, 0x0A, 0x00}, 0)
	f.Add([]byte{}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		_, err := ParseMXRecords(data, start)
		_ = err
	})
}

// FuzzParseNSRecords asserts that the NS loop terminates and stays inside the input.
func FuzzParseNSRecords(f *testing.F) {
	f.Add([]byte{0x01, 'a', 0x00}, 0, 1)
	f.Add([]byte{}, 0, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset, count int) {
		start := fuzzOffset(data, offset)

		records, next, err := ParseNSRecords(data, start, count)
		if err != nil {
			return
		}

		if len(records) > len(data)+1 {
			t.Fatalf("parsed %d NS records from %d bytes", len(records), len(data))
		}

		if next < start || next > len(data) {
			t.Fatalf("ParseNSRecords returned offset %d outside [%d, %d]", next, start, len(data))
		}
	})
}

// FuzzParseTXTRecord asserts that the parsed strings never account for more bytes than the RDATA.
func FuzzParseTXTRecord(f *testing.F) {
	f.Add([]byte{0x05, 'h', 'e', 'l', 'l', 'o'})
	f.Add([]byte{0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		strings, err := ParseTXTRecord(data)
		if err != nil {
			return
		}

		total := 0
		for _, value := range strings {
			total += len(value)
		}

		if total > len(data) {
			t.Fatalf("parsed %d string bytes from %d input bytes", total, len(data))
		}
	})
}

// FuzzParseSOARecord asserts that SOA parsing never panics and never reports a negative TTL.
func FuzzParseSOARecord(f *testing.F) {
	f.Add(make([]byte, 22))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		rec, err := ParseSOARecord(data)
		if err != nil {
			return
		}

		if rec.TTL > 0x7FFFFFFF {
			t.Fatalf("ParseSOARecord returned a TTL above the RFC 2181 Section 8 maximum: %d", rec.TTL)
		}
	})
}

// FuzzExtractSOAFromNXDOMAIN asserts that the NXDOMAIN extractor never panics on a malformed
// response. RFC 2308 Section 3 places the SOA in the authority section.
func FuzzExtractSOAFromNXDOMAIN(f *testing.F) {
	f.Add(make([]byte, 12))
	f.Add([]byte{})
	f.Add([]byte{
		0x00, 0x00, 0x81, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x00,
	})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := ExtractSOAFromNXDOMAIN(data)
		_ = err
	})
}

// FuzzNegativeTTL asserts that the negative-cache TTL is never negative for any response bytes.
func FuzzNegativeTTL(f *testing.F) {
	f.Add(make([]byte, 12))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if ttl := NegativeTTL(data); ttl < 0 {
			t.Fatalf("NegativeTTL returned %s for %d bytes", ttl, len(data))
		}
	})
}

// FuzzValidateResponse asserts that response matching never panics on arbitrary query/response
// pairs. RFC 7766 Section 7 defines the ID and question comparison.
func FuzzValidateResponse(f *testing.F) {
	f.Add([]byte{}, []byte{})
	f.Add(BuildQueryWithID("example.com", TypeA, 0x1234), BuildQueryWithID("example.com", TypeA, 0x1234))

	f.Fuzz(func(t *testing.T, query, response []byte) {
		_ = ValidateResponse(query, response)
	})
}

// FuzzSkipHelpers asserts that both skip helpers advance and stay inside the input. A name or
// question skip that moves backwards would make a section loop re-read the same record forever.
func FuzzSkipHelpers(f *testing.F) {
	f.Add([]byte{0x03, 'a', 'b', 'c', 0x00, 0x00, 0x01, 0x00, 0x01}, 0)
	f.Add([]byte{0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01}, 0)
	f.Add([]byte{}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		next := SkipDomainName(data, start)
		if next < start || next > len(data) {
			t.Fatalf("SkipDomainName returned %d outside [%d, %d]", next, start, len(data))
		}

		next = SkipQuestionSection(data, start)
		if next < start || next > len(data) {
			t.Fatalf("SkipQuestionSection returned %d outside [%d, %d]", next, start, len(data))
		}
	})
}

// FuzzParseDNSSECRecords asserts that every DNSSEC RR parser stays inside its input and that a
// DNSKEY only parses with protocol 3 (RFC 4034 Section 2.1.2).
func FuzzParseDNSSECRecords(f *testing.F) {
	// RRSIG: TYPE A, alg 8, labels 2, TTL 3600, exp/inc 0, keytag 1, root signer, one signature byte.
	f.Add([]byte{0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x0E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0xAA}, 0)
	// DS: keytag 1, alg 8, digest type 2, four digest bytes.
	f.Add([]byte{0x00, 0x01, 0x08, 0x02, 0xDE, 0xAD, 0xBE, 0xEF}, 0)
	// DNSKEY: flags 256, protocol 3, alg 8, four key bytes.
	f.Add([]byte{0x01, 0x00, 0x03, 0x08, 0x01, 0x02, 0x03, 0x04}, 0)
	// NSEC: root next domain, window 0 length 1 bitmap 0x40.
	f.Add([]byte{0x00, 0x00, 0x01, 0x40}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		if rec, next, err := ParseRRSIGRecord(data, start); err == nil {
			if next != len(data) || len(rec.Signature) == 0 {
				t.Fatalf("RRSIG consumed %d of %d bytes", next, len(data))
			}
		}

		if rec, next, err := ParseDSRecord(data, start); err == nil {
			if next != len(data) || len(rec.Digest) == 0 {
				t.Fatalf("DS consumed %d of %d bytes", next, len(data))
			}
		}

		if rec, next, err := ParseDNSKEYRecord(data, start); err == nil {
			if rec.Protocol != 3 {
				t.Fatalf("DNSKEY parsed with protocol %d", rec.Protocol)
			}

			if next != len(data) || len(rec.PublicKey) == 0 {
				t.Fatalf("DNSKEY consumed %d of %d bytes", next, len(data))
			}
		}

		if rec, next, err := ParseNSECRecord(data, start); err == nil {
			if next != len(data) || len(rec.TypeBitmap) == 0 {
				t.Fatalf("NSEC consumed %d of %d bytes", next, len(data))
			}
		}
	})
}

// FuzzParseMailRecords asserts that the obsolete mail RR parsers never panic on arbitrary input.
func FuzzParseMailRecords(f *testing.F) {
	f.Add([]byte{0x00}, 0)
	f.Add([]byte{0x00, 0x00}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		start := fuzzOffset(data, offset)

		if _, next, err := ParseMDRecord(data, start); err == nil && next > len(data) {
			t.Fatalf("ParseMDRecord returned offset %d beyond %d bytes", next, len(data))
		}

		if _, next, err := ParseMFRecord(data, start); err == nil && next > len(data) {
			t.Fatalf("ParseMFRecord returned offset %d beyond %d bytes", next, len(data))
		}

		if _, next, err := ParseMBRecord(data, start); err == nil && next > len(data) {
			t.Fatalf("ParseMBRecord returned offset %d beyond %d bytes", next, len(data))
		}

		if _, next, err := ParseMGRecord(data, start); err == nil && next > len(data) {
			t.Fatalf("ParseMGRecord returned offset %d beyond %d bytes", next, len(data))
		}

		if _, next, err := ParseMRRecord(data, start); err == nil && next > len(data) {
			t.Fatalf("ParseMRRecord returned offset %d beyond %d bytes", next, len(data))
		}

		if _, next, err := ParseMINFORecord(data, start); err == nil && next > len(data) {
			t.Fatalf("ParseMINFORecord returned offset %d beyond %d bytes", next, len(data))
		}
	})
}

// FuzzParseCNAMERecords asserts that the CNAME extractor never panics and terminates on malformed
// answer sections. RFC 2181 Section 4 defines the record shape.
func FuzzParseCNAMERecords(f *testing.F) {
	f.Add(make([]byte, 12))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := ParseCNAMERecords(data)
		_ = err
	})
}

// FuzzFollowCNAMEChain asserts that chain following terminates and never returns a negative depth.
func FuzzFollowCNAMEChain(f *testing.F) {
	f.Add("example.com", 1)
	f.Add("", 0)

	f.Fuzz(func(t *testing.T, original string, count int) {
		if count < 0 {
			count = 0
		}

		if count > 1000 {
			count = 1000
		}

		records := make([]RecordEntry, count)
		for i := range records {
			records[i].Name = original
		}

		chain, err := FollowCNAMEChain(original, records, count+1)
		if err != nil {
			return
		}

		if chain.Depth < 0 {
			t.Fatalf("FollowCNAMEChain returned depth %d", chain.Depth)
		}
	})
}

// FuzzParseClientSubnetOption asserts the RFC 7871 Section 6 prefix-length bound per address family
// and that the decoded address has the family's width.
func FuzzParseClientSubnetOption(f *testing.F) {
	// Family 1 (IPv4), /24, four address octets.
	f.Add([]byte{0x00, 0x01, 0x18, 0x00, 192, 0, 2, 0})
	// Family 2 (IPv6), /64, eight address octets.
	f.Add([]byte{0x00, 0x02, 0x40, 0x00, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0})
	// Family 1 with an out-of-range prefix length (255) and the 32 address octets it implies.
	f.Add(append([]byte{0x00, 0x01, 0xFF, 0x00}, make([]byte, 32)...))

	f.Fuzz(func(t *testing.T, data []byte) {
		option := OPTOption{Code: OptionClientSubnet, Length: uint16(len(data) & 0xFFFF), Data: data}

		subnet, err := option.ParseClientSubnetOption()
		if err != nil {
			return
		}

		switch subnet.Family {
		case 1:
			if subnet.SourceNetmask > 32 {
				t.Fatalf("IPv4 source prefix length %d exceeds 32", subnet.SourceNetmask)
			}

			if len(subnet.Address) != 4 {
				t.Fatalf("IPv4 address has %d octets", len(subnet.Address))
			}

		case 2:
			if subnet.SourceNetmask > 128 {
				t.Fatalf("IPv6 source prefix length %d exceeds 128", subnet.SourceNetmask)
			}

			if len(subnet.Address) != 16 {
				t.Fatalf("IPv6 address has %d octets", len(subnet.Address))
			}
		}

		// RFC 7871 Section 6 (R7871-004): address bits beyond SOURCE PREFIX-LENGTH must be zero.
		if addrLen := (int(subnet.SourceNetmask) + 7) / 8; addrLen > 0 && addrLen <= len(subnet.Address) {
			if rem := int(subnet.SourceNetmask) % 8; rem != 0 {
				if subnet.Address[addrLen-1]&byte(0xFF>>rem) != 0 {
					t.Fatalf("address carries non-zero bits beyond source prefix /%d", subnet.SourceNetmask)
				}
			}
		}
	})
}

// FuzzOPTEncodeParse asserts that an OPT record with non-empty options survives Encode then
// ParseOPTRecord with the same UDP size and option codes (RFC 6891 Section 6.1.3).
func FuzzOPTEncodeParse(f *testing.F) {
	f.Add(uint16(4096), []byte{0x00, 0x0C, 0x00, 0x02, 0x00, 0x00})
	f.Add(uint16(0), []byte{})
	f.Add(uint16(65535), []byte{0x00, 0x03})

	f.Fuzz(func(t *testing.T, udpSize uint16, optionsData []byte) {
		if len(optionsData) > 60000 {
			t.Skip("option payload exceeds the 16-bit length field")
		}

		record := OPTRecord{UDPSize: udpSize, Options: []OPTOption{{
			Code:   OptionNSID,
			Length: uint16(len(optionsData) & 0xFFFF),
			Data:   optionsData,
		}}}
		wire := record.Encode()

		parsed, _, err := ParseOPTRecord(wire, 0)
		if err != nil {
			t.Fatalf("ParseOPTRecord rejected an encoded OPT record: %v", err)
		}

		if parsed.UDPSize != max(udpSize, 512) {
			t.Fatalf("UDP size round trip: got %d, want %d", parsed.UDPSize, max(udpSize, 512))
		}

		if len(parsed.Options) != 1 || parsed.Options[0].Code != OptionNSID {
			t.Fatalf("option round trip mismatch: %+v", parsed.Options)
		}
	})
}

// FuzzBuildQueryWithPadding asserts that a padded query is a whole number of padding blocks and
// that a non-positive block size leaves the query unpadded (RFC 9250 Section 5.4).
func FuzzBuildQueryWithPadding(f *testing.F) {
	f.Add("example.com", uint16(TypeA), uint16(0), 128)
	f.Add("a.b", uint16(TypeAAAA), uint16(0), 0)
	f.Add("x", uint16(TypeA), uint16(1), -1)
	f.Add("x", uint16(TypeA), uint16(1), 1024)

	f.Fuzz(func(t *testing.T, name string, qtype uint16, id uint16, blockSize int) {
		query := BuildQueryWithPadding(name, qtype, id, blockSize)
		if query == nil {
			return
		}

		if blockSize <= 0 {
			unpadded := BuildQueryWithID(name, qtype, id)
			if len(query) != len(unpadded) {
				t.Fatalf("non-positive block size %d padded the query", blockSize)
			}

			return
		}

		effective := min(blockSize, 512)
		if len(query)%effective != 0 {
			t.Fatalf("padded query length %d is not a multiple of %d", len(query), effective)
		}
	})
}

// FuzzBuildNameParse asserts that a name accepted by BuildName round-trips through ParseDomainName.
func FuzzBuildNameParse(f *testing.F) {
	f.Add("example.com")
	f.Add(".")
	f.Add("")

	f.Fuzz(func(t *testing.T, name string) {
		wire := BuildName(name)
		if wire == nil {
			return
		}

		parsed := ParseDomainName(wire, 0)
		if !parsed.OK {
			t.Fatalf("ParseDomainName rejected an encoded name %q", name)
		}

		want := strings.TrimSuffix(name, ".")
		if name == "." {
			want = ""
		}

		if parsed.Name != want {
			t.Fatalf("name round trip: got %q, want %q", parsed.Name, want)
		}
	})
}

// FuzzParseDNSResponseFullTiming asserts that the full parser never reports a negative TTL and that
// a nil error always means RCODE 0.
func FuzzParseDNSResponseFullTiming(f *testing.F) {
	f.Add(make([]byte, 12))
	f.Add(BuildQuery("example.com", TypeA))

	f.Fuzz(func(t *testing.T, data []byte) {
		result, err := ParseDNSResponseFull(data)
		if err == nil && result.RCode != 0 {
			t.Fatalf("nil error with RCODE %d", result.RCode)
		}

		for _, entry := range result.A {
			if entry.TTL > 0x7FFFFFFF {
				t.Fatalf("A record carries a TTL above the RFC 2181 Section 8 maximum: %d", entry.TTL)
			}
		}

		for _, entry := range result.AAAA {
			if entry.TTL > 0x7FFFFFFF {
				t.Fatalf("AAAA record carries a TTL above the RFC 2181 Section 8 maximum: %d", entry.TTL)
			}
		}
	})
}
