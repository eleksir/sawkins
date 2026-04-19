package dnswire

import (
	"net"
	"testing"
)

func TestParseAAAARecord_CopiesAddress(t *testing.T) {
	t.Parallel()

	data := make([]byte, net.IPv6len)
	copy(data, net.ParseIP("2001:db8::1").To16())

	var result Result

	parseAAAARecord(data, 0, net.IPv6len, 60, &result)

	if len(result.AAAA) != 1 {
		t.Fatalf("AAAA records = %d, want 1", len(result.AAAA))
	}

	data[net.IPv6len-1] = 0xFF

	got, ok := result.AAAA[0].Rdata.(net.IP)
	if !ok {
		t.Fatalf("Rdata type = %T, want net.IP", result.AAAA[0].Rdata)
	}

	if !got.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("Rdata = %v, changed after the source buffer was mutated", got)
	}
}
