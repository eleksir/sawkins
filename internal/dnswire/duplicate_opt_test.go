package dnswire

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestParseDNSResponseFull_DuplicateOPT(t *testing.T) {
	t.Parallel()

	packet := BuildPacket(0x1234, FlagQR,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		nil,
	)
	packet = append(packet, (&OPTRecord{UDPSize: 4096}).Encode()...)
	packet = append(packet, (&OPTRecord{UDPSize: 4096}).Encode()...)
	binary.BigEndian.PutUint16(packet[10:12], 2) // ARCOUNT.

	if _, err := ParseDNSResponseFull(packet); !errors.Is(err, ErrDuplicateOPT) {
		t.Fatalf("ParseDNSResponseFull() error = %v, want ErrDuplicateOPT", err)
	}
}
