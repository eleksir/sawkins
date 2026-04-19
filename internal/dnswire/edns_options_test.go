package dnswire

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestParseNSIDOption(t *testing.T) {
	t.Log("RFC 5001: NSID option parsing")

	opt := OPTOption{
		Code:   OptionNSID,
		Length: 8,
		Data:   []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
	}

	nsid, err := opt.ParseNSIDOption()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if nsid.Nsid != "0102030405060708" {
		t.Errorf("expected NSID 0102030405060708, got %s", nsid.Nsid)
	}
}

func TestParseNSIDOption_InvalidCode(t *testing.T) {
	t.Log("RFC 5001: NSID option with wrong code")

	opt := OPTOption{
		Code:   OptionCookie,
		Length: 8,
		Data:   []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
	}

	_, err := opt.ParseNSIDOption()
	if err == nil {
		t.Fatal("expected error for wrong option code")
	}
}

func TestParseClientSubnetOption_IPv4(t *testing.T) {
	t.Log("RFC 7871: Client Subnet IPv4 parsing")

	data := []byte{
		0x00, 0x01, // Family = IPv4
		0x18,             // Source netmask = /24
		0x00,             // Scope netmask = /0
		0xC0, 0xA8, 0x01, // Address = 192.168.1.0, truncated to ceil(24/8) octets
	}

	opt := OPTOption{
		Code:   OptionClientSubnet,
		Length: uint16(len(data)),
		Data:   data,
	}

	cs, err := opt.ParseClientSubnetOption()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cs.Family != 1 {
		t.Errorf("expected family 1 (IPv4), got %d", cs.Family)
	}

	if cs.SourceNetmask != 24 {
		t.Errorf("expected source netmask 24, got %d", cs.SourceNetmask)
	}

	if !cs.Address.Equal(net.IPv4(192, 168, 1, 0)) {
		t.Errorf("expected address 192.168.1.0, got %v", cs.Address)
	}
}

func TestParseClientSubnetOption_IPv6(t *testing.T) {
	t.Log("RFC 7871: Client Subnet IPv6 parsing")

	data := []byte{
		0x00, 0x02, // Family = IPv6
		0x30,                   // Source netmask = /48
		0x00,                   // Scope netmask = /0
		0x20, 0x01, 0x0D, 0xB8, // Address prefix
		0x00, 0x00,
	}

	opt := OPTOption{
		Code:   OptionClientSubnet,
		Length: uint16(len(data)),
		Data:   data,
	}

	cs, err := opt.ParseClientSubnetOption()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cs.Family != 2 {
		t.Errorf("expected family 2 (IPv6), got %d", cs.Family)
	}

	if cs.SourceNetmask != 48 {
		t.Errorf("expected source netmask 48, got %d", cs.SourceNetmask)
	}
}

func TestParseCookieOption(t *testing.T) {
	t.Log("RFC 7873: Cookie option parsing")

	clientCookie := [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	serverCookie := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22}

	data := make([]byte, 0, 16)
	data = append(data, clientCookie[:]...)
	data = append(data, serverCookie...)

	opt := OPTOption{
		Code:   OptionCookie,
		Length: uint16(len(data)),
		Data:   data,
	}

	cookie, err := opt.ParseCookieOption()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cookie.ClientCookie != clientCookie {
		t.Errorf("unexpected client cookie")
	}

	if len(cookie.ServerCookie) != 8 {
		t.Errorf("expected 8 server cookie bytes, got %d", len(cookie.ServerCookie))
	}
}

func TestParseCookieOption_Lengths(t *testing.T) {
	cases := []struct {
		name string
		len  int
		ok   bool
	}{
		{"client-only-8", 8, true},
		{"client-plus-server-16", 16, true},
		{"max-40", 40, true},
		{"nine", 9, false},
		{"twelve", 12, false},
		{"fifteen", 15, false},
		{"forty-one", 41, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opt := OPTOption{Code: OptionCookie, Data: make([]byte, tc.len)}

			_, err := opt.ParseCookieOption()
			if tc.ok && err != nil {
				t.Errorf("length %d: unexpected error %v", tc.len, err)
			}

			if !tc.ok && err == nil {
				t.Errorf("length %d: expected an error", tc.len)
			}
		})
	}
}

func TestOPTRecord_FindOptionByCode(t *testing.T) {
	t.Log("RFC 6891: OPT record find option by code")

	opt := &OPTRecord{
		UDPSize: 4096,
		Options: []OPTOption{
			{Code: OptionNSID, Length: 8, Data: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}},
			{Code: OptionCookie, Length: 8, Data: make([]byte, 8)},
		},
	}

	found := opt.FindOptionByCode(OptionCookie)
	if found == nil {
		t.Fatal("expected to find Cookie option")
	}

	if found.Code != OptionCookie {
		t.Errorf("expected option code %d, got %d", OptionCookie, found.Code)
	}

	notFound := opt.FindOptionByCode(OptionClientSubnet)
	if notFound != nil {
		t.Error("expected nil for missing option")
	}
}

func TestOPTRecord_ParseNSID(t *testing.T) {
	t.Log("RFC 6891: OPT record ParseNSID helper")

	opt := &OPTRecord{
		UDPSize: 4096,
		Options: []OPTOption{
			{Code: OptionNSID, Length: 8, Data: []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE}},
		},
	}

	nsid, err := opt.ParseNSID()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if nsid.Nsid != "deadbeefcafebabe" {
		t.Errorf("expected deadbeefcafebabe, got %s", nsid.Nsid)
	}
}

func TestBuildClientSubnetOption(t *testing.T) {
	t.Log("RFC 7871: Build Client Subnet option")

	ip := net.IPv4(10, 0, 0, 0)
	opt := BuildClientSubnetOption(ip, 8)

	if opt.Code != OptionClientSubnet {
		t.Errorf("expected code %d, got %d", OptionClientSubnet, opt.Code)
	}

	if opt.Length < 4 {
		t.Errorf("expected length >= 4, got %d", opt.Length)
	}
}

func TestBuildCookieOption(t *testing.T) {
	t.Log("RFC 7873: Build Cookie option")

	clientCookie := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	opt := BuildCookieOption(clientCookie)

	if opt.Code != OptionCookie {
		t.Errorf("expected code %d, got %d", OptionCookie, opt.Code)
	}

	if opt.Length != 8 {
		t.Errorf("expected length 8, got %d", opt.Length)
	}
}

func TestOPTRecord_String(t *testing.T) {
	t.Log("RFC 6891: OPT record String representation")

	opt := &OPTRecord{
		UDPSize:  4096,
		ExtRCODE: 0,
		Version:  0,
		Flags:    0x8000,
		Options:  []OPTOption{},
	}

	s := opt.String()
	if s == "" {
		t.Fatal("expected non-empty string")
	}
}

func TestBuildClientSubnetOption_TruncatesAndMasks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		ip     net.IP
		mask   uint8
		family uint16
		addr   []byte
	}{
		{name: "ipv4 /24", ip: net.IPv4(1, 2, 3, 4), mask: 24, family: 1, addr: []byte{1, 2, 3}},
		{name: "ipv4 /20 masks host bits", ip: net.IPv4(1, 2, 3, 4), mask: 20, family: 1, addr: []byte{1, 2, 0}},
		{name: "ipv4 /0", ip: net.IPv4(1, 2, 3, 4), mask: 0, family: 1},
		{
			name:   "ipv6 /64",
			ip:     net.ParseIP("2001:db8::1"),
			mask:   64,
			family: 2,
			addr:   []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0},
		},
		{
			name:   "ipv6 /60 masks host bits",
			ip:     net.ParseIP("2001:db8:abcd:1234::1"),
			mask:   60,
			family: 2,
			addr:   []byte{0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0x12, 0x30},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opt := BuildClientSubnetOption(tc.ip, tc.mask)
			if opt.Code != OptionClientSubnet {
				t.Fatalf("code = %d, want %d", opt.Code, OptionClientSubnet)
			}

			if opt.Length != uint16(4+len(tc.addr)) {
				t.Fatalf("length = %d, want %d", opt.Length, 4+len(tc.addr))
			}

			if got := binary.BigEndian.Uint16(opt.Data[0:2]); got != tc.family {
				t.Fatalf("family = %d, want %d", got, tc.family)
			}

			if opt.Data[2] != tc.mask || opt.Data[3] != 0 {
				t.Fatalf("source/scope = %d/%d, want %d/0", opt.Data[2], opt.Data[3], tc.mask)
			}

			if !bytes.Equal(opt.Data[4:], tc.addr) {
				t.Fatalf("address = % X, want % X", opt.Data[4:], tc.addr)
			}
		})
	}
}

func TestNSIDQueryForm(t *testing.T) {
	opt := BuildNSIDQueryOption()
	if opt.Code != OptionNSID || len(opt.Data) != 0 || opt.Length != 0 {
		t.Fatalf("NSID query option = %+v, want code %d with empty data", opt, OptionNSID)
	}

	nsid, err := opt.ParseNSIDOption()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if nsid.Nsid != "" {
		t.Errorf("Nsid = %q, want empty", nsid.Nsid)
	}
}

// TestParseClientSubnetOption_RejectsWrongAddressLength reproduces F-141: the parser required at
// least ceil(prefix/8) ADDRESS octets but accepted extra ones, while RFC 7871 Section 6 treats too
// few or too many ADDRESS octets as malformed.
func TestParseClientSubnetOption_RejectsWrongAddressLength(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "IPv4 /24 with an extra octet",
			data: []byte{0x00, 0x01, 0x18, 0x00, 0xC0, 0xA8, 0x01, 0x00},
		},
		{
			name: "IPv4 /24 with one octet",
			data: []byte{0x00, 0x01, 0x18, 0x00, 0xC0},
		},
		{
			name: "IPv6 /48 with an extra octet",
			data: []byte{0x00, 0x02, 0x30, 0x00, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opt := OPTOption{
				Code:   OptionClientSubnet,
				Length: uint16(len(tc.data)),
				Data:   tc.data,
			}

			if _, err := opt.ParseClientSubnetOption(); err == nil {
				t.Error("ParseClientSubnetOption() = nil error, want a malformed-option error")
			}
		})
	}
}
