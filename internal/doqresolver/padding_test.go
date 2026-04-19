package doqresolver

import (
	"encoding/binary"
	"testing"

	"sawkins/internal/dnswire"
)

func TestBuildQuery_Padded(t *testing.T) {
	t.Parallel()

	query := buildQuery("example.com", dnswire.TypeA)
	if len(query)%dnswire.PaddingBlockSize != 0 {
		t.Fatalf("query length %d is not a multiple of %d", len(query), dnswire.PaddingBlockSize)
	}

	if got := binary.BigEndian.Uint16(query[0:2]); got != 0 {
		t.Fatalf("ID = %d, want 0", got)
	}
}
