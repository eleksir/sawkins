package dnswire

import "testing"

// TestParseClientSubnetOption_RejectsOutOfFamilyPrefix is the regression test for the prefix and
// trailing-bit validation found by FuzzParseClientSubnetOption (RFC 7871 Section 6, R7871-004).
func TestParseClientSubnetOption_RejectsOutOfFamilyPrefix(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"ipv4 prefix 33", append([]byte{0x00, 0x01, 33, 0x00}, make([]byte, 5)...)},
		{"ipv4 prefix 255", append([]byte{0x00, 0x01, 255, 0x00}, make([]byte, 32)...)},
		{"ipv6 prefix 129", append([]byte{0x00, 0x02, 129, 0x00}, make([]byte, 17)...)},
		{"nonzero bits beyond prefix", []byte{0x00, 0x01, 20, 0x00, 0xC0, 0x00, 0x02, 0xFF}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			option := OPTOption{Code: OptionClientSubnet, Length: uint16(len(tc.data)), Data: tc.data}

			if _, err := option.ParseClientSubnetOption(); err == nil {
				t.Fatal("expected the malformed Client Subnet option to be rejected")
			}
		})
	}
}

// TestParseClientSubnetOption_AcceptsZeroHostBits pins the accepted side of the same contract: a
// prefix-aligned address parses with the family width.
func TestParseClientSubnetOption_AcceptsZeroHostBits(t *testing.T) {
	option := OPTOption{
		Code:   OptionClientSubnet,
		Length: 7,
		Data:   []byte{0x00, 0x01, 20, 0x00, 0xC0, 0x00, 0x00},
	}

	subnet, err := option.ParseClientSubnetOption()
	if err != nil {
		t.Fatalf("ParseClientSubnetOption returned %v", err)
	}

	if len(subnet.Address) != 4 {
		t.Fatalf("address has %d octets, want 4", len(subnet.Address))
	}

	if subnet.SourceNetmask != 20 {
		t.Fatalf("source prefix length is %d, want 20", subnet.SourceNetmask)
	}
}
