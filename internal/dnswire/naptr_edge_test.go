package dnswire

import (
	"errors"
	"testing"
)

func TestParseNAPTRRecord_ExclusiveRegexpAndReplacement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		flags   string
		service string
		regexp  string
		replace []byte
		wantErr bool
	}{
		{
			name:    "regexp with root replacement",
			flags:   "U",
			service: "SIP+D2U",
			regexp:  "!^.*$!sip:info@example.com!",
			replace: []byte{0x00},
		},
		{
			name:    "regexp with non-root replacement",
			flags:   "U",
			service: "SIP+D2U",
			regexp:  "!^.*$!sip:info@example.com!",
			replace: BuildName("example.com"),
			wantErr: true,
		},
		{
			name:    "empty regexp with replacement",
			service: "SIP+D2U",
			replace: BuildName("example.com"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, _, err := ParseNAPTRRecord(buildNAPTRData(tc.flags, tc.service, tc.regexp, tc.replace), 0)
			if tc.wantErr && !errors.Is(err, ErrInvalidNAPTR) {
				t.Fatalf("ParseNAPTRRecord() error = %v, want ErrInvalidNAPTR", err)
			}

			if !tc.wantErr && err != nil {
				t.Fatalf("ParseNAPTRRecord() error = %v, want nil", err)
			}
		})
	}
}

func TestParseNAPTRRecord_CompressedReplacement(t *testing.T) {
	t.Parallel()

	// Replacement is a compression pointer (0xC0 0x00), which RFC 3403 Section 4.1 forbids.
	data := buildNAPTRData("", "SIP+D2U", "", []byte{0xC0, 0x00})

	if _, _, err := ParseNAPTRRecord(data, 0); !errors.Is(err, ErrInvalidNAPTR) {
		t.Fatalf("ParseNAPTRRecord() error = %v, want ErrInvalidNAPTR", err)
	}
}

func buildNAPTRData(flags, service, regexp string, replacement []byte) []byte {
	data := []byte{0x00, 0x01, 0x00, 0x01}

	for _, s := range []string{flags, service, regexp} {
		data = append(data, byte(len(s)))
		data = append(data, []byte(s)...)
	}

	return append(data, replacement...)
}
