package dnswire

import (
	"errors"
	"testing"
)

// TestValidateResponse_NonASCIIExact covers F-158: RFC 1035 Section 2.3.3 compares names
// case-insensitively for ASCII letters only; every other octet must match exactly. Unicode case
// folding and invalid-UTF-8 collapsing must not make two different names match.
func TestValidateResponse_NonASCIIExact(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		queryName string
		respName  string
		wantErr   bool
	}{
		{name: "identical", queryName: "example.test", respName: "example.test"},
		{name: "ASCII case variant", queryName: "example.test", respName: "EXAMPLE.TEST"},
		{name: "different ASCII name", queryName: "example.test", respName: "exampl3.test", wantErr: true},
		{name: "non-ASCII case variant", queryName: "exämple.test", respName: "exÄmple.test", wantErr: true},
		{name: "invalid UTF-8 octet differs", queryName: "a\xffb.test", respName: "a\xfeb.test", wantErr: true},
		{name: "invalid UTF-8 octet identical", queryName: "a\xffb.test", respName: "a\xffb.test"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			query := BuildQueryWithID(tc.queryName, TypeA, 0x1234)
			if query == nil {
				t.Fatalf("BuildQueryWithID(%q) returned nil", tc.queryName)
			}

			response := BuildPacket(0x1234, FlagQR,
				[]Question{{Name: tc.respName, QType: TypeA, QClass: ClassIN}}, nil)
			if response == nil {
				t.Fatalf("BuildPacket(%q) returned nil", tc.respName)
			}

			err := ValidateResponse(query, response)
			if tc.wantErr && !errors.Is(err, ErrResponseMismatch) {
				t.Fatalf("ValidateResponse(%q, %q) error = %v, want ErrResponseMismatch",
					tc.queryName, tc.respName, err)
			}

			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateResponse(%q, %q) error = %v, want nil", tc.queryName, tc.respName, err)
			}
		})
	}
}

// TestASCIIEqualFold documents the comparison primitive: ASCII letters fold, every other octet is
// compared exactly.
func TestASCIIEqualFold(t *testing.T) {
	t.Parallel()

	tests := []struct {
		a, b string
		want bool
	}{
		{a: "example.test", b: "EXAMPLE.TEST", want: true},
		{a: "exämple", b: "exÄmple", want: false},
		{a: "a\xffb", b: "a\xfeb", want: false},
		{a: "a\xffb", b: "a\xffb", want: true},
		{a: "abc", b: "abd", want: false},
		{a: "abc", b: "abcd", want: false},
		{a: "", b: "", want: true},
	}

	for _, tc := range tests {
		if got := asciiEqualFoldBytes([]byte(tc.a), []byte(tc.b)); got != tc.want {
			t.Fatalf("asciiEqualFoldBytes(%q, %q) = %t, want %t", tc.a, tc.b, got, tc.want)
		}
	}
}
