package dnswire

import (
	"testing"
)

func TestIsStandardType(t *testing.T) {
	t.Log("RFC 1035 Section 3.2.2: Standard type range checking")

	tests := []struct {
		t    uint16
		want bool
	}{
		{0, false},
		{1, true},      // A
		{2, true},      // NS
		{5, true},      // CNAME
		{6, true},      // SOA
		{15, true},     // MX
		{16, true},     // TXT
		{28, true},     // AAAA
		{33, true},     // SRV
		{41, true},     // OPT
		{255, true},    // ANY
		{256, true},    // Still in range
		{511, true},    // Upper bound
		{512, false},   // Out of range
		{65535, false}, // MAX
	}

	for _, tt := range tests {
		got := IsStandardType(tt.t)
		if got != tt.want {
			t.Errorf("IsStandardType(%d) = %v, want %v", tt.t, got, tt.want)
		}
	}
}

func TestIsReservedType(t *testing.T) {
	t.Log("RFC 6891 Appendix B: Reserved type checking")

	tests := []struct {
		t    uint16
		want bool
	}{
		{254, true},  // Reserved
		{255, true},  // Reserved (ANY)
		{1, false},   // A
		{28, false},  // AAAA
		{253, false}, // Not reserved
		{256, false}, // Not reserved
	}

	for _, tt := range tests {
		got := IsReservedType(tt.t)
		if got != tt.want {
			t.Errorf("IsReservedType(%d) = %v, want %v", tt.t, got, tt.want)
		}
	}
}

func TestIsPrivateUseType(t *testing.T) {
	t.Log("RFC 6891: Private use type range checking")

	tests := []struct {
		t    uint16
		want bool
	}{
		{249, false},
		{250, true}, // Start of private use
		{251, true},
		{252, true},
		{253, true},
		{254, true},
		{255, true}, // End of private use
		{256, false},
		{1, false},
	}

	for _, tt := range tests {
		got := IsPrivateUseType(tt.t)
		if got != tt.want {
			t.Errorf("IsPrivateUseType(%d) = %v, want %v", tt.t, got, tt.want)
		}
	}
}

func TestGetRecordTypeName_Standard(t *testing.T) {
	t.Log("RFC 1035 Section 3.2.2: Standard record type names")

	tests := []struct {
		t    uint16
		want string
	}{
		{t: TypeA, want: "A"},
		{t: TypeNS, want: "NS"},
		{t: TypeMD, want: "MD (OBSOLETE)"},
		{t: TypeMF, want: "MF (OBSOLETE)"},
		{t: TypeCNAME, want: "CNAME"},
		{t: TypeSOA, want: "SOA"},
		{t: TypeMB, want: "MB (EXPERIMENTAL)"},
		{t: TypeMG, want: "MG (EXPERIMENTAL)"},
		{t: TypeMR, want: "MR (EXPERIMENTAL)"},
		{t: TypeNULL, want: "NULL (OBSOLETE)"},
		{t: TypeWKS, want: "WKS (OBSOLETE)"},
		{t: TypePTR, want: "PTR"},
		{t: TypeHINFO, want: "HINFO (OBSOLETE)"},
		{t: TypeMINFO, want: "MINFO (OBSOLETE)"},
		{t: TypeMX, want: "MX"},
		{t: TypeTXT, want: "TXT"},
		{t: TypeAAAA, want: "AAAA"},
		{t: TypeSRV, want: "SRV"},
	}

	for _, tt := range tests {
		got := getRecordTypeName(tt.t)
		if got != tt.want {
			t.Errorf("getRecordTypeName(%d) = %q, want %q", tt.t, got, tt.want)
		}
	}
}

func TestGetRecordTypeName_Extended(t *testing.T) {
	t.Log("Modern RFCs: Extended record type names")

	tests := []struct {
		t    uint16
		want string
	}{
		{t: TypeOPT, want: "OPT (EDNS0)"},
		{t: TypeDS, want: "DS"},
		{t: TypeDNSKEY, want: "DNSKEY"},
		{t: TypeRRSIG, want: "RRSIG"},
		{t: TypeNSEC, want: "NSEC"},
		{t: TypeCAA, want: "CAA"},
		{t: TypeHTTPS, want: "HTTPS"},
	}

	for _, tt := range tests {
		got := getRecordTypeName(tt.t)
		if got != tt.want {
			t.Errorf("getRecordTypeName(%d) = %q, want %q", tt.t, got, tt.want)
		}
	}
}

func TestGetRecordTypeName_Unknown(t *testing.T) {
	t.Log("Unknown record type returns TYPE<n>")

	got := getRecordTypeName(999)
	want := "TYPE999"
	if got != want {
		t.Errorf("getRecordTypeName(999) = %q, want %q", got, want)
	}
}

func TestRecordTypeConstants(t *testing.T) {
	t.Log("RFC 1035 Section 3.2.2: Record type constant values")

	tests := []struct {
		name string
		got  uint16
		want uint16
	}{
		{"TypeA", TypeA, 1},
		{"TypeNS", TypeNS, 2},
		{"TypeCNAME", TypeCNAME, 5},
		{"TypeSOA", TypeSOA, 6},
		{"TypePTR", TypePTR, 12},
		{"TypeMX", TypeMX, 15},
		{"TypeTXT", TypeTXT, 16},
		{"TypeAAAA", TypeAAAA, 28},
		{"TypeSRV", TypeSRV, 33},
		{"TypeOPT", TypeOPT, 41},
		{"TypeDS", TypeDS, 43},
		{"TypeRRSIG", TypeRRSIG, 46},
		{"TypeDNSKEY", TypeDNSKEY, 48},
		{"TypeNSEC", TypeNSEC, 47},
		{"TypeHTTPS", TypeHTTPS, 65},
		{"TypeCAA", TypeCAA, 257},
	}

	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %d, want %d", tt.name, tt.got, tt.want)
		}
	}
}
