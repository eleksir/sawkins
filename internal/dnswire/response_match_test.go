package dnswire

import (
	"errors"
	"testing"
)

func TestValidateResponse(t *testing.T) {
	t.Parallel()

	query := BuildQueryWithID("example.com", TypeA, 0x1234)

	response := func(id uint16, name string, qtype uint16, flags uint16) []byte {
		return BuildPacket(id, flags,
			[]Question{{Name: name, QType: qtype, QClass: ClassIN}},
			[]RR{{Name: name, RType: qtype, RClass: ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}}},
		)
	}

	tests := []struct {
		name     string
		response []byte
		wantErr  bool
	}{
		{
			name:     "match",
			response: response(0x1234, "example.com", TypeA, FlagQR|FlagRD),
		},
		{
			name:     "case-insensitive name",
			response: response(0x1234, "EXAMPLE.com", TypeA, FlagQR|FlagRD),
		},
		{
			name:     "no question section",
			response: BuildPacket(0x1234, FlagQR|FlagRD, nil, nil),
		},
		{
			name:     "wrong id",
			response: response(0x9999, "example.com", TypeA, FlagQR|FlagRD),
			wantErr:  true,
		},
		{
			name:     "not a response",
			response: response(0x1234, "example.com", TypeA, FlagRD),
			wantErr:  true,
		},
		{
			name:     "wrong qtype",
			response: response(0x1234, "example.com", TypeAAAA, FlagQR|FlagRD),
			wantErr:  true,
		},
		{
			name:     "wrong qname",
			response: response(0x1234, "other.com", TypeA, FlagQR|FlagRD),
			wantErr:  true,
		},
		{
			name: "wrong qclass",
			response: BuildPacket(0x1234, FlagQR|FlagRD,
				[]Question{{Name: "example.com", QType: TypeA, QClass: 3}},
				nil,
			),
			wantErr: true,
		},
		{
			name:     "short response",
			response: []byte{0x12, 0x34},
			wantErr:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateResponse(query, tc.response)
			if tc.wantErr && !errors.Is(err, ErrResponseMismatch) {
				t.Fatalf("ValidateResponse() error = %v, want ErrResponseMismatch", err)
			}

			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateResponse() error = %v, want nil", err)
			}
		})
	}
}
