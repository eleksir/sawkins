package dnswire

import (
	"encoding/binary"
	"testing"
)

func TestBuildQueryWithPadding(t *testing.T) {
	t.Parallel()

	query := BuildQueryWithPadding("example.com", TypeA, 0, PaddingBlockSize)
	if len(query)%PaddingBlockSize != 0 {
		t.Fatalf("query length %d is not a multiple of %d", len(query), PaddingBlockSize)
	}

	if got := binary.BigEndian.Uint16(query[0:2]); got != 0 {
		t.Fatalf("ID = %d, want 0", got)
	}

	if got := binary.BigEndian.Uint16(query[10:12]); got != 1 {
		t.Fatalf("ARCOUNT = %d, want 1", got)
	}

	result, err := ParseDNSResponseFull(query)
	if err != nil {
		t.Fatalf("ParseDNSResponseFull() error = %v", err)
	}

	if result.OPT == nil {
		t.Fatal("OPT record missing")
	}

	opt := result.OPT.FindOptionByCode(OptionPadding)
	if opt == nil {
		t.Fatal("padding option missing")
	}

	if len(opt.Data) != int(opt.Length) {
		t.Fatalf("padding data length = %d, want %d", len(opt.Data), opt.Length)
	}

	unpadded := BuildQueryWithPadding("example.com", TypeA, 0, 0)
	if got := binary.BigEndian.Uint16(unpadded[10:12]); got != 0 {
		t.Fatalf("ARCOUNT = %d for an unpadded query, want 0", got)
	}
}
