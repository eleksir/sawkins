package dnsresolver

import "testing"

// FuzzParseDNSResponse asserts that the UDP/TCP response classifier never panics, rejects a
// truncated response (RFC 7766 Section 5), and never reports a negative TTL.
func FuzzParseDNSResponse(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 12))
	f.Add([]byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x01, 0x00, 0x01})
	f.Add([]byte{0x12, 0x34, 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x01, 0x00, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		result, err := parseDNSResponse(data)

		if len(data) >= 3 && data[2]&0x02 != 0 && err == nil {
			t.Fatal("parseDNSResponse accepted a truncated (TC=1) response")
		}

		if err != nil {
			return
		}

		for _, entry := range result.A {
			if entry.TTL < 0 {
				t.Fatalf("A entry carries negative TTL %s", entry.TTL)
			}
		}

		for _, entry := range result.AAAA {
			if entry.TTL < 0 {
				t.Fatalf("AAAA entry carries negative TTL %s", entry.TTL)
			}
		}
	})
}
