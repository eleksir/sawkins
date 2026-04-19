package dnswire

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestParseDNSResponseFull_ExtendedRCODE(t *testing.T) {
	t.Parallel()

	packet := BuildPacket(0x1234, FlagQR,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		nil,
	)

	opt := (&OPTRecord{UDPSize: 4096, ExtRCODE: 1, Version: 0}).Encode()
	packet = append(packet, opt...)
	binary.BigEndian.PutUint16(packet[10:12], 1) // ARCOUNT.

	result, err := ParseDNSResponseFull(packet)
	if result.RCode != 16 {
		t.Fatalf("RCode = %d, want 16", result.RCode)
	}

	var rcErr *RCError
	if !errors.As(err, &rcErr) {
		t.Fatalf("error = %v, want *RCError", err)
	}

	if rcErr.FullCode != 16 || !rcErr.Extended {
		t.Fatalf("RCError = %+v, want FullCode 16 and Extended", rcErr)
	}
}
