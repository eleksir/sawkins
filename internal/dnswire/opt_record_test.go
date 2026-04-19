package dnswire

import (
	"errors"
	"testing"
)

func TestParseOPTRecord(t *testing.T) {
	// Create a minimal OPT record:
	// Name: 0 (root)
	// Type: 41 (OPT)
	// UDP Size: 4096
	// Ext RCODE: 0
	// Version: 0
	// Flags: 0
	// RDLENGTH: 0
	optData := []byte{
		0x00,       // Name: root
		0x00, 0x29, // Type: OPT (41)
		0x10, 0x00, // UDP Size: 4096
		0x00,       // Ext RCODE: 0
		0x00,       // Version: 0
		0x00, 0x00, // Flags: 0
		0x00, 0x00, // RDLENGTH: 0
	}

	opt, offset, err := ParseOPTRecord(optData, 0)
	if err != nil {
		t.Fatalf("ParseOPTRecord failed: %v", err)
	}

	if offset != len(optData) {
		t.Errorf("Expected offset %d, got %d", len(optData), offset)
	}

	if opt.UDPSize != 4096 {
		t.Errorf("Expected UDPSize 4096, got %d", opt.UDPSize)
	}

	if opt.Version != 0 {
		t.Errorf("Expected Version 0, got %d", opt.Version)
	}

	if len(opt.Options) != 0 {
		t.Errorf("Expected 0 options, got %d", len(opt.Options))
	}
}

func TestParseOPTRecordWithDOBit(t *testing.T) {
	// OPT record with DO bit set
	optData := []byte{
		0x00,       // Name: root
		0x00, 0x29, // Type: OPT (41)
		0x10, 0x00, // UDP Size: 4096
		0x00,       // Ext RCODE: 0
		0x00,       // Version: 0
		0x80, 0x00, // Flags: DO bit set (0x8000)
		0x00, 0x00, // RDLENGTH: 0
	}

	opt, _, err := ParseOPTRecord(optData, 0)
	if err != nil {
		t.Fatalf("ParseOPTRecord failed: %v", err)
	}

	if !opt.DOBit() {
		t.Error("Expected DO bit to be set")
	}
}

func TestParseOPTRecordWithOption(t *testing.T) {
	// OPT record with NSID option (code 3)
	optionData := []byte{
		0x00,       // Name: root
		0x00, 0x29, // Type: OPT (41)
		0x10, 0x00, // UDP Size: 4096
		0x00,       // Ext RCODE: 0
		0x00,       // Version: 0
		0x00, 0x00, // Flags: 0
		0x00, 0x04, // RDLENGTH: 4
		0x00, 0x03, // Option code: NSID (3)
		0x00, 0x00, // Option length: 0
	}

	opt, offset, err := ParseOPTRecord(optionData, 0)
	if err != nil {
		t.Fatalf("ParseOPTRecord failed: %v", err)
	}

	if offset != len(optionData) {
		t.Errorf("Expected offset %d, got %d", len(optionData), offset)
	}

	if len(opt.Options) != 1 {
		t.Fatalf("Expected 1 option, got %d", len(opt.Options))
	}

	if opt.Options[0].Code != 3 {
		t.Errorf("Expected option code 3 (NSID), got %d", opt.Options[0].Code)
	}
}

func TestParseOPTRecord_TooShort(t *testing.T) {
	optData := []byte{0x00, 0x00}

	_, _, err := ParseOPTRecord(optData, 0)
	if err == nil {
		t.Fatal("Expected error for too short data")
	}
}

func TestParseOPTRecord_InvalidType(t *testing.T) {
	// Record with wrong type (not OPT)
	optData := []byte{
		0x00,       // Name: root
		0x00, 0x01, // Type: A (1) - wrong!
		0x10, 0x00, // UDP Size
		0x00,       // Ext RCODE
		0x00,       // Version
		0x00, 0x00, // Flags
		0x00, 0x00, // RDLENGTH
	}

	_, _, err := ParseOPTRecord(optData, 0)
	if err != ErrInvalidOPT {
		t.Fatalf("Expected ErrInvalidOPT, got %v", err)
	}
}

func TestOPTRecord_SetDOBit(t *testing.T) {
	opt := &OPTRecord{
		UDPSize:  4096,
		ExtRCODE: 0,
		Version:  0,
		Flags:    0,
	}

	if opt.DOBit() {
		t.Fatal("DO bit should not be set initially")
	}

	opt.SetDOBit()

	if !opt.DOBit() {
		t.Fatal("DO bit should be set after SetDOBit()")
	}
}

func TestParseOptions(t *testing.T) {
	// Test with multiple options
	data := []byte{
		0x00, 0x03, // Option code: NSID (3)
		0x00, 0x02, // Option length: 2
		0x01, 0x02, // Option data
		0x00, 0x0C, // Option code: Cookie (12)
		0x00, 0x01, // Option length: 1
		0xAB, // Option data
	}

	options, err := parseOptions(data)
	if err != nil {
		t.Fatalf("parseOptions() error = %v", err)
	}

	if len(options) != 2 {
		t.Fatalf("Expected 2 options, got %d", len(options))
	}

	if options[0].Code != 3 {
		t.Errorf("Expected first option code 3, got %d", options[0].Code)
	}

	if options[0].Length != 2 {
		t.Errorf("Expected first option length 2, got %d", options[0].Length)
	}

	if options[1].Code != 12 {
		t.Errorf("Expected second option code 12, got %d", options[1].Code)
	}
}

func TestParseOptions_Truncated(t *testing.T) {
	// Truncated option data.
	data := []byte{
		0x00, 0x03, // Option code: NSID (3)
		0x00, 0x02, // Option length: 2
		0x01, // Only 1 byte of data (should be 2)
	}

	if _, err := parseOptions(data); !errors.Is(err, ErrInvalidOPT) {
		t.Fatalf("parseOptions() error = %v, want ErrInvalidOPT", err)
	}
}

func TestParseOPTRecord_UDPSizeFloor(t *testing.T) {
	t.Parallel()

	opt := (&OPTRecord{UDPSize: 128, Version: 0}).Encode()

	rec, _, err := ParseOPTRecord(opt, 0)
	if err != nil {
		t.Fatalf("ParseOPTRecord() error = %v", err)
	}

	if rec.UDPSize != 512 {
		t.Fatalf("UDPSize = %d, want 512", rec.UDPSize)
	}
}

func TestParseOPTRecord_DuplicatePadding(t *testing.T) {
	t.Parallel()

	opt := (&OPTRecord{
		UDPSize: 4096,
		Options: []OPTOption{
			{Code: OptionPadding, Length: 0},
			{Code: OptionPadding, Length: 0},
		},
	}).Encode()

	if _, _, err := ParseOPTRecord(opt, 0); !errors.Is(err, ErrDuplicatePadding) {
		t.Fatalf("ParseOPTRecord() error = %v, want ErrDuplicatePadding", err)
	}
}
