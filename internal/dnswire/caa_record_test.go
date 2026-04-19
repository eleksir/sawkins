package dnswire

import (
	"errors"
	"testing"
)

// buildHTTPSRData assembles HTTPS RDATA: priority, an uncompressed target name, and raw SvcParams.
func buildHTTPSRData(priority uint16, target string, svcParams []byte) []byte {
	rdata := []byte{byte(priority >> 8), byte(priority)}
	rdata = append(rdata, BuildName(target)...)
	rdata = append(rdata, svcParams...)

	return rdata
}

func svcParam(key uint16, value []byte) []byte {
	param := []byte{byte(key >> 8), byte(key), byte(len(value) >> 8), byte(len(value))}

	return append(param, value...)
}

func TestParseCAARecord_Valid(t *testing.T) {
	t.Log("RFC 8659 Section 4.1: CAA record parsing")

	data := []byte{
		0x00,                    // Flags = 0 (not critical)
		0x05,                    // Tag length = 5
		'i', 's', 's', 'u', 'e', // Tag = "issue"
		'd', 'i', 'g', 'i', 'c', 'e', 'r', 't', '.', 'c', 'o', 'm', // Value
	}

	caa, _, err := ParseCAARecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if caa.Flags != 0 {
		t.Errorf("expected flags 0, got %d", caa.Flags)
	}

	if caa.Tag != "issue" {
		t.Errorf("expected tag 'issue', got %s", caa.Tag)
	}

	if caa.Value != "digicert.com" {
		t.Errorf("expected value 'digicert.com', got %s", caa.Value)
	}

	if caa.IsCritical() {
		t.Error("expected IsCritical to be false")
	}
}

func TestParseCAARecord_Critical(t *testing.T) {
	cases := []struct {
		name  string
		flags byte
		want  bool
	}{
		{"issuer-critical-msb", 0x80, true},
		{"reserved-lsb", 0x01, false},
		{"none", 0x00, false},
		{"both", 0x81, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte{tc.flags, 0x05, 'i', 's', 's', 'u', 'e', 'x'}

			caa, _, err := ParseCAARecord(data, 0)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got := caa.IsCritical(); got != tc.want {
				t.Errorf("IsCritical() = %v, want %v (flags 0x%02X)", got, tc.want, tc.flags)
			}
		})
	}
}

func TestParseCAARecord_TooShort(t *testing.T) {
	t.Log("RFC 8659 Section 4.1: CAA record too short")

	data := []byte{0x00}

	_, _, err := ParseCAARecord(data, 0)
	if err == nil {
		t.Fatal("expected error for short data")
	}
}

func TestParseHTTPSRecord_Valid(t *testing.T) {
	t.Log("RFC 9460 Section 2: HTTPS record parsing")

	// alpn="h2" is one length-prefixed identifier: 0x02 'h' '2'.
	svcParams := svcParam(SvcParamKeyALPN, []byte{0x02, 'h', '2'})
	data := buildHTTPSRData(1, "example.com", svcParams)

	https, _, err := ParseHTTPSRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if https.Priority != 1 {
		t.Errorf("expected priority 1, got %d", https.Priority)
	}

	if https.Target != "example.com" {
		t.Errorf("expected target 'example.com', got %s", https.Target)
	}

	if len(https.SvcParams) != len(svcParams) {
		t.Errorf("expected %d svc param bytes, got %d", len(svcParams), len(https.SvcParams))
	}
}

func TestParseHTTPSRecord_ValidMultipleOrderedParams(t *testing.T) {
	t.Log("RFC 9460 Section 2.2: SvcParamKeys appear in increasing numeric order")

	svcParams := append(svcParam(SvcParamKeyALPN, []byte{0x02, 'h', '3'}),
		svcParam(SvcParamKeyPort, []byte{0x01, 0xbb})...)
	data := buildHTTPSRData(1, "example.com", svcParams)

	https, _, err := ParseHTTPSRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(https.SvcParams) != len(svcParams) {
		t.Errorf("expected %d svc param bytes, got %d", len(svcParams), len(https.SvcParams))
	}
}

func TestParseHTTPSRecord_AliasModeWithoutParams(t *testing.T) {
	t.Log("RFC 9460 Section 2.4.2: AliasMode (SvcPriority 0) carries no SvcParams")

	data := buildHTTPSRData(0, "example.net", nil)

	https, _, err := ParseHTTPSRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if https.Priority != 0 || https.Target != "example.net" {
		t.Fatalf("got priority %d target %q", https.Priority, https.Target)
	}
}

func TestParseHTTPSRecord_Malformed(t *testing.T) {
	t.Log("RFC 9460 Section 2.2: a malformed RR makes the client reject the entire RRset")

	alpnH2 := func() []byte { return svcParam(SvcParamKeyALPN, []byte{0x02, 'h', '2'}) }

	tests := []struct {
		name      string
		rdata     []byte
		wantError error
	}{
		{
			name:      "empty rdata",
			rdata:     nil,
			wantError: ErrInvalidHTTPS,
		},
		{
			name:      "priority only",
			rdata:     []byte{0x00, 0x01},
			wantError: ErrInvalidHTTPS,
		},
		{
			name:      "duplicate key",
			rdata:     buildHTTPSRData(1, "example.com", append(alpnH2(), alpnH2()...)),
			wantError: ErrMalformedSvcParams,
		},
		{
			name: "descending keys",
			rdata: buildHTTPSRData(1, "example.com", append(
				svcParam(SvcParamKeyPort, []byte{0x01, 0xbb}), alpnH2()...)),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "length overrun",
			rdata:     buildHTTPSRData(1, "example.com", []byte{0x00, 0x01, 0x00, 0x08}),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "truncated key header",
			rdata:     buildHTTPSRData(1, "example.com", []byte{0x00, 0x01}),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "port wrong length",
			rdata:     buildHTTPSRData(1, "example.com", svcParam(SvcParamKeyPort, []byte{0x01})),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "no-default-alpn carries a value",
			rdata:     buildHTTPSRData(1, "example.com", svcParam(SvcParamKeyNoDefaultALPN, []byte{0x00})),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "ipv4hint not a multiple of four",
			rdata:     buildHTTPSRData(1, "example.com", svcParam(SvcParamKeyIPv4Hint, make([]byte, 5))),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "ipv6hint not a multiple of sixteen",
			rdata:     buildHTTPSRData(1, "example.com", svcParam(SvcParamKeyIPv6Hint, make([]byte, 15))),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "alpn with empty identifier",
			rdata:     buildHTTPSRData(1, "example.com", svcParam(SvcParamKeyALPN, []byte{0x00})),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "mandatory list contains key zero",
			rdata:     buildHTTPSRData(1, "example.com", svcParam(SvcParamKeyMandatory, []byte{0x00, 0x00})),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "mandatory list odd length",
			rdata:     buildHTTPSRData(1, "example.com", svcParam(SvcParamKeyMandatory, []byte{0x00})),
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "compressed target after a label",
			rdata:     []byte{0x00, 0x01, 0x01, 'a', 0xC0, 0x00},
			wantError: ErrMalformedSvcParams,
		},
		{
			name:      "compressed target name",
			rdata:     []byte{0x00, 0x01, 0xC0, 0x00},
			wantError: ErrMalformedSvcParams,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ParseHTTPSRecord(tc.rdata, 0)
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("got error %v, want %v", err, tc.wantError)
			}
		})
	}
}

func TestHTTPSRecord_String(t *testing.T) {
	t.Log("RFC 9460 Section 2: HTTPS record String representation")

	https := &HTTPSRRRecord{
		Priority: 1,
		Target:   "example.com",
	}

	s := https.String()
	if s == "" {
		t.Fatal("expected non-empty string")
	}
}

func TestCAARecord_String(t *testing.T) {
	t.Log("RFC 8659 Section 4.1: CAA record String representation")

	caa := &CAARecord{
		Flags: 0x80,
		Tag:   "issue",
		Value: "example.com",
	}

	s := caa.String()
	if s == "" {
		t.Fatal("expected non-empty string")
	}
}

func TestParseCAARecord_ZeroTagLength(t *testing.T) {
	t.Parallel()

	// FLAGS=0, TAG LENGTH=0, no value. RFC 8659 requires a tag length of at least 1.
	if _, _, err := ParseCAARecord([]byte{0x00, 0x00}, 0); !errors.Is(err, ErrInvalidCAA) {
		t.Fatalf("ParseCAARecord() error = %v, want ErrInvalidCAA", err)
	}
}

func TestParseHTTPSRecord_AliasModeIgnoresParams(t *testing.T) {
	t.Parallel()

	// Priority 0 (AliasMode) with an ALPN parameter: RFC 9460 Section 2.4.2 says to ignore it.
	https, _, err := ParseHTTPSRecord(
		buildHTTPSRData(0, "example.net", svcParam(SvcParamKeyALPN, []byte{0x02, 'h', '2'})), 0,
	)
	if err != nil {
		t.Fatalf("ParseHTTPSRecord() error = %v, want nil", err)
	}

	if len(https.SvcParams) != 0 {
		t.Fatalf("SvcParams = % X, want empty (ignored)", https.SvcParams)
	}
}

// Campaign 15 F-151 regression: R8659-001 defines the CAA Tag as ASCII alphanumerics only.
func TestParseCAARecord_TagCharset(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		tag     string
		wantErr error
	}{
		{name: "issue", tag: "issue"},
		{name: "iodef", tag: "iodef"},
		{name: "digits", tag: "123"},
		{name: "mixed case", tag: "Issue"},
		{name: "bang", tag: "a!", wantErr: ErrInvalidCAA},
		{name: "space", tag: "is su", wantErr: ErrInvalidCAA},
		{name: "hyphen", tag: "a-b", wantErr: ErrInvalidCAA},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			data := append([]byte{0x00, byte(len(tc.tag))}, tc.tag...)
			data = append(data, 'v')

			_, _, err := ParseCAARecord(data, 0)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseCAARecord(tag=%q) error = %v, want %v", tc.tag, err, tc.wantErr)
			}
		})
	}
}
