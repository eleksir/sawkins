package dnswire

import (
	"testing"
)

func TestParseEXPIREOption(t *testing.T) {
	t.Log("RFC 7314 Section 3: EXPIRE option parsing")

	opt := OPTOption{
		Code:   OptionEXPIRE,
		Length: 4,
		Data:   []byte{0x00, 0x00, 0x0E, 0x10},
	}

	expire, err := opt.ParseEXPIREOption()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if expire.Expire != 3600 {
		t.Errorf("expected expire 3600, got %d", expire.Expire)
	}
}

func TestParseEXPIREOption_InvalidCode(t *testing.T) {
	t.Log("RFC 7314 Section 3: EXPIRE option with wrong code")

	opt := OPTOption{
		Code:   OptionNSID,
		Length: 4,
		Data:   []byte{0x00, 0x00, 0x00, 0x01},
	}

	_, err := opt.ParseEXPIREOption()
	if err == nil {
		t.Fatal("expected error for wrong option code")
	}
}

func TestParseEXPIREOption_Short(t *testing.T) {
	t.Log("RFC 7314 Section 3: EXPIRE option too short")

	opt := OPTOption{
		Code:   OptionEXPIRE,
		Length: 2,
		Data:   []byte{0x00, 0x01},
	}

	_, err := opt.ParseEXPIREOption()
	if err == nil {
		t.Fatal("expected error for short data")
	}
}

func TestBuildEXPIREOption(t *testing.T) {
	t.Log("RFC 7314 Section 3: Build EXPIRE option")

	opt := BuildEXPIREOption(7200)

	if opt.Code != OptionEXPIRE {
		t.Errorf("expected code %d, got %d", OptionEXPIRE, opt.Code)
	}

	if opt.Length != 4 {
		t.Errorf("expected length 4, got %d", opt.Length)
	}

	if len(opt.Data) != 4 {
		t.Errorf("expected data length 4, got %d", len(opt.Data))
	}
}

func TestOPTRecord_ParseEXPIRE(t *testing.T) {
	t.Log("RFC 7314 Section 3: OPT record ParseEXPIRE helper")

	opt := &OPTRecord{
		UDPSize: 4096,
		Options: []OPTOption{
			{Code: OptionEXPIRE, Length: 4, Data: []byte{0x00, 0x00, 0x0E, 0x10}},
		},
	}

	expire, err := opt.ParseEXPIRE()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if expire.Expire != 3600 {
		t.Errorf("expected expire 3600, got %d", expire.Expire)
	}
}

func TestOPTRecord_ParseEXPIRE_NotFound(t *testing.T) {
	t.Log("RFC 7314 Section 3: OPT record ParseEXPIRE when missing")

	opt := &OPTRecord{
		UDPSize: 4096,
		Options: []OPTOption{
			{Code: OptionNSID, Length: 8, Data: make([]byte, 8)},
		},
	}

	_, err := opt.ParseEXPIRE()
	if err == nil {
		t.Fatal("expected error for missing EXPIRE option")
	}
}

func TestEXPIREOption_String(t *testing.T) {
	t.Log("RFC 7314 Section 3: EXPIRE option String representation")

	expire := &EXPIREOption{Expire: 3600}

	s := expire.String()
	if s == "" {
		t.Fatal("expected non-empty string")
	}
}

func TestBuildEXPIREQueryOption(t *testing.T) {
	t.Parallel()

	opt := BuildEXPIREQueryOption()

	if opt.Code != OptionEXPIRE {
		t.Fatalf("code = %d, want %d", opt.Code, OptionEXPIRE)
	}

	if opt.Length != 0 || len(opt.Data) != 0 {
		t.Fatalf("query EXPIRE must be zero-length, got length %d data %d", opt.Length, len(opt.Data))
	}
}
