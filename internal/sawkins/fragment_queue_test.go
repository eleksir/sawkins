package sawkins

import (
	"net"
	"sync"
	"testing"
	"time"
)

// TestHandleFragment_CapsQueuePerFragment covers F-58: the reassembly queue keeps at most one payload
// per fragment number. Production only passes frag != 0, but the helper must not grow without bound.
func TestHandleFragment_CapsQueuePerFragment(t *testing.T) {
	t.Parallel()

	s := &Server{}

	queue := make(map[uint8][]udpFragment)

	var mu sync.Mutex

	var maxFrag uint8

	for i := range 10 {
		s.handleFragment(0, false, []byte{byte(i)}, nil, 0, &net.UDPAddr{}, queue, &mu, &maxFrag)
	}

	if got := len(queue[0]); got > 1 {
		t.Fatalf("reassemblyQueue[0] holds %d payloads, want at most 1", got)
	}
}

// RFC 1928 Section 7: only a FRAG lower than the highest processed resets the queue; a retransmitted
// fragment with the same number must not discard the sequence.
func TestHandleFragment_DuplicateHighestKeepsQueue(t *testing.T) {
	t.Parallel()

	s := &Server{}

	now := time.Now()
	queue := map[uint8][]udpFragment{
		1: {{data: []byte("one"), received: now}},
		2: {{data: []byte("two"), received: now}},
	}

	var mu sync.Mutex

	maxSeen := uint8(2)
	pkt := []byte{0, 0, 2, 1, 192, 0, 2, 1, 0, 53, 't', 'w', 'o'}

	s.handleFragment(2, false, []byte("two"), pkt, 10, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, queue, &mu, &maxSeen)

	if _, ok := queue[1]; !ok {
		t.Fatal("duplicate of the highest FRAG flushed fragment 1; only a lower FRAG may reset the queue")
	}

	if maxSeen != 2 {
		t.Fatalf("maxFragSeen = %d, want 2", maxSeen)
	}
}

func TestHandleFragment_LowerFragmentFlushes(t *testing.T) {
	t.Parallel()

	s := &Server{}

	now := time.Now()
	queue := map[uint8][]udpFragment{
		1: {{data: []byte("one"), received: now}},
		2: {{data: []byte("two"), received: now}},
	}

	var mu sync.Mutex

	maxSeen := uint8(2)
	pkt := []byte{0, 0, 1, 1, 192, 0, 2, 1, 0, 53, 'o', 'n', 'e'}

	s.handleFragment(1, false, []byte("one"), pkt, 10, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, queue, &mu, &maxSeen)

	if _, ok := queue[2]; ok {
		t.Fatal("lower FRAG did not flush the higher fragment")
	}
}
