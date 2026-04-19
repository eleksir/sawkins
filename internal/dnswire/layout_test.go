package dnswire

import (
	"testing"
	"unsafe"
)

// TestRecordLayoutSize pins the packed size of the parsed RR views. RFC 1035 Section 4.1.3 and
// RFC 2181 Section 8 define the TTL as an unsigned 32-bit field (SPEC R1035-011, R2181-002).
// Representing it as int64 added 8 bytes of trailing padding to every record entry, which is
// multiplied by every address and authority record in a response; this test fails if a field is
// widened or the field order regresses.
func TestRecordLayoutSize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		got  uintptr
		max  uintptr
	}{
		{name: "RecordEntry", got: unsafe.Sizeof(RecordEntry{}), max: 40},
		{name: "TXTRecordEntry", got: unsafe.Sizeof(TXTRecordEntry{}), max: 48},
		{name: "SOARecord", got: unsafe.Sizeof(SOARecord{}), max: 56},
	}

	for _, tc := range tests {
		if tc.got > tc.max {
			t.Errorf("%s size = %d, want <= %d", tc.name, tc.got, tc.max)
		}
	}
}
