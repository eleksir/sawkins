package sawkins

import (
	"net"
	"sync"
	"testing"
)

// TestHandleFragment_OversizeIsDropped reproduces F-142: when reassembly exceeded
// maxReassemblySize, the handler logged a drop but still forwarded the partial payload.
func TestHandleFragment_OversizeIsDropped(t *testing.T) {
	server := &Server{}

	queue := make(map[uint8][]udpFragment)

	var (
		mu      sync.Mutex
		maxSeen uint8
	)

	client := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53000}

	// A 10-byte IPv4 SOCKS5 UDP header; the payload is not reached when the datagram is dropped.
	pktData := []byte{0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0, 53}
	dataOffset := len(pktData)

	first := make([]byte, 40000)

	if req := server.handleFragment(1, false, first, pktData, dataOffset, client, queue, &mu, &maxSeen); req != nil {
		t.Fatalf("non-final fragment produced a request with payload %d", len(req.payload))
	}

	last := make([]byte, 40000)

	req := server.handleFragment(2, true, last, pktData, dataOffset, client, queue, &mu, &maxSeen)
	if req != nil {
		t.Fatalf("oversize datagram was forwarded with payload %d, want dropped", len(req.payload))
	}

	if len(queue) != 0 {
		t.Errorf("reassembly queue length = %d after an oversize drop, want 0", len(queue))
	}

	if maxSeen != 0 {
		t.Errorf("maxFragSeen = %d after an oversize drop, want 0", maxSeen)
	}
}
