package dnswire

import (
	"errors"
	"testing"
)

func TestParseDNSKEYRecord_ProtocolMustBeThree(t *testing.T) {
	t.Parallel()

	if _, _, err := ParseDNSKEYRecord([]byte{0x01, 0x00, 0x02, 0x08, 0xAA}, 0); !errors.Is(err, ErrInvalidDNSKEY) {
		t.Fatalf("ParseDNSKEYRecord(protocol=2) error = %v, want ErrInvalidDNSKEY", err)
	}

	if _, _, err := ParseDNSKEYRecord([]byte{0x01, 0x00, 0x03, 0x08, 0xAA}, 0); err != nil {
		t.Fatalf("ParseDNSKEYRecord(protocol=3) error = %v, want nil", err)
	}
}

func TestParseNSECRecord_BitmapValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{
			name:    "missing bitmap",
			data:    []byte{0x00},
			wantErr: true,
		},
		{
			name:    "zero-length block",
			data:    []byte{0x00, 0x00, 0x00},
			wantErr: true,
		},
		{
			name:    "trailing zero octet",
			data:    []byte{0x00, 0x00, 0x02, 0x80, 0x00},
			wantErr: true,
		},
		{
			name:    "descending windows",
			data:    []byte{0x00, 0x01, 0x01, 0x80, 0x00, 0x01, 0x80},
			wantErr: true,
		},
		{
			name: "valid bitmap",
			data: []byte{0x00, 0x00, 0x01, 0x40},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, _, err := ParseNSECRecord(tc.data, 0)
			if tc.wantErr && !errors.Is(err, ErrInvalidNSEC) {
				t.Fatalf("ParseNSECRecord() error = %v, want ErrInvalidNSEC", err)
			}

			if !tc.wantErr && err != nil {
				t.Fatalf("ParseNSECRecord() error = %v, want nil", err)
			}
		})
	}
}

func TestParseNSECRecord_CompressedNextDomain(t *testing.T) {
	t.Parallel()

	// Next Domain Name is a compression pointer (0xC0 0x00), which RFC 4034 Section 4.1 forbids.
	data := []byte{0xC0, 0x00, 0x00, 0x01, 0x40}

	if _, _, err := ParseNSECRecord(data, 0); !errors.Is(err, ErrInvalidNSEC) {
		t.Fatalf("ParseNSECRecord() error = %v, want ErrInvalidNSEC", err)
	}
}

func TestParseRRSIGRecord_CompressedSignerName(t *testing.T) {
	t.Parallel()

	// 18 fixed bytes, then a compressed Signer's Name (0xC0 0x00).
	data := make([]byte, 20)
	data[18] = 0xC0

	if _, _, err := ParseRRSIGRecord(data, 0); !errors.Is(err, ErrInvalidRRSIG) {
		t.Fatalf("ParseRRSIGRecord() error = %v, want ErrInvalidRRSIG", err)
	}
}

// TestParseDNSResponseFull_NSECRealType covers F-167: the NSEC RR type is 47 (RFC 4034 Section 4), so
// a real NSEC answer must be parsed, and type 52 (TLSA) must not be treated as an NSEC.
func TestParseDNSResponseFull_NSECRealType(t *testing.T) {
	t.Parallel()

	// Next Domain Name = root; window 0, length 1, bitmap 0x40 (type 1).
	rdata := []byte{0x00, 0x00, 0x01, 0x40}

	for _, tc := range []struct {
		name string
		typ  uint16
		want int
	}{
		{"NSEC type 47", 47, 1},
		{"TLSA type 52", 52, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			msg := BuildPacket(1, FlagQR, nil, []RR{
				{Name: ".", RType: tc.typ, RClass: ClassIN, TTL: 300, RData: rdata},
			})

			result, err := ParseDNSResponseFull(msg)
			if err != nil {
				t.Fatalf("ParseDNSResponseFull() error = %v", err)
			}

			if len(result.NSEC) != tc.want {
				t.Fatalf("len(NSEC) = %d, want %d", len(result.NSEC), tc.want)
			}
		})
	}
}
