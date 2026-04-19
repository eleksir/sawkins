package dnswire

import "testing"

// TestParseDNSResponseFull_RDataBoundary covers F-51: a variable-length RDATA parser must stop at
// RDLENGTH, not consume the following record.
func TestParseDNSResponseFull_RDataBoundary(t *testing.T) {
	t.Parallel()

	t.Run("HTTPS followed by A", func(t *testing.T) {
		t.Parallel()

		msg := BuildPacket(1, FlagQR, nil, []RR{
			{Name: ".", RType: TypeHTTPS, RClass: ClassIN, TTL: 300, RData: []byte{0x00, 0x01, 0x00}},
			{Name: ".", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}},
		})

		result, err := ParseDNSResponseFull(msg)
		if err != nil {
			t.Fatalf("ParseDNSResponseFull() error = %v", err)
		}

		if len(result.HTTPS) != 1 {
			t.Fatalf("len(HTTPS) = %d, want 1", len(result.HTTPS))
		}

		if len(result.A) != 1 {
			t.Fatalf("len(A) = %d, want 1", len(result.A))
		}
	})

	t.Run("CAA followed by A", func(t *testing.T) {
		t.Parallel()

		caaData := append([]byte{0x00, 0x05}, []byte("issue")...)
		caaData = append(caaData, []byte("ca.example")...)

		msg := BuildPacket(1, FlagQR, nil, []RR{
			{Name: ".", RType: TypeCAA, RClass: ClassIN, TTL: 300, RData: caaData},
			{Name: ".", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}},
		})

		result, err := ParseDNSResponseFull(msg)
		if err != nil {
			t.Fatalf("ParseDNSResponseFull() error = %v", err)
		}

		if len(result.CAA) != 1 {
			t.Fatalf("len(CAA) = %d, want 1", len(result.CAA))
		}

		if result.CAA[0].Value != "ca.example" {
			t.Fatalf("CAA value = %q, want %q", result.CAA[0].Value, "ca.example")
		}
	})
}

// TestParseDNSResponseFull_MXRDATABoundary covers F-168: an MX RR with RDLENGTH < 2 has no PREFERENCE
// and must not read one from the following record.
func TestParseDNSResponseFull_MXRDATABoundary(t *testing.T) {
	t.Parallel()

	msg := BuildPacket(1, FlagQR, nil, []RR{
		{Name: ".", RType: TypeMX, RClass: ClassIN, TTL: 300, RData: []byte{}},
		{Name: ".", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}},
	})

	result, err := ParseDNSResponseFull(msg)
	if err != nil {
		t.Fatalf("ParseDNSResponseFull() error = %v", err)
	}

	if len(result.MX) != 0 {
		t.Fatalf("len(MX) = %d, want 0 (RDLENGTH 0 has no PREFERENCE); got %+v", len(result.MX), result.MX)
	}

	if len(result.A) != 1 {
		t.Fatalf("len(A) = %d, want 1", len(result.A))
	}
}

// TestParseDNSResponseFull_ValidMX keeps the bounded MX parser from over-rejecting a normal record.
func TestParseDNSResponseFull_ValidMX(t *testing.T) {
	t.Parallel()

	exchange := BuildName("mail.example.com")
	if exchange == nil {
		t.Fatal("BuildName(mail.example.com) = nil")
	}

	rdata := append([]byte{0x00, 0x0A}, exchange...)

	msg := BuildPacket(1, FlagQR, nil, []RR{
		{Name: ".", RType: TypeMX, RClass: ClassIN, TTL: 300, RData: rdata},
	})

	result, err := ParseDNSResponseFull(msg)
	if err != nil {
		t.Fatalf("ParseDNSResponseFull() error = %v", err)
	}

	if len(result.MX) != 1 {
		t.Fatalf("len(MX) = %d, want 1", len(result.MX))
	}

	if result.MX[0].Priority != 10 || result.MX[0].Exchange != "mail.example.com" {
		t.Fatalf("MX = %+v, want priority 10 exchange mail.example.com", result.MX[0])
	}
}

// TestParseDNSResponseFull_MalformedTXTSkipped covers F-169: a TXT RDATA whose character-string
// overruns RDLENGTH is malformed; the RR is skipped, not emitted as an empty TXT entry.
func TestParseDNSResponseFull_MalformedTXTSkipped(t *testing.T) {
	t.Parallel()

	msg := BuildPacket(1, FlagQR, nil, []RR{
		{Name: ".", RType: TypeTXT, RClass: ClassIN, TTL: 300, RData: []byte{0x05, 'h', 'e', 'l'}},
		{Name: ".", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}},
	})

	result, err := ParseDNSResponseFull(msg)
	if err != nil {
		t.Fatalf("ParseDNSResponseFull() error = %v", err)
	}

	if len(result.TXT) != 0 {
		t.Fatalf("len(TXT) = %d, want 0; got %+v", len(result.TXT), result.TXT)
	}

	if len(result.A) != 1 {
		t.Fatalf("len(A) = %d, want 1", len(result.A))
	}
}
