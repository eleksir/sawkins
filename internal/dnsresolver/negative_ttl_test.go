package dnsresolver

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"sawkins/internal/resolver"
)

func TestResolveUDP_NegativeTTLFromSOA(t *testing.T) {
	t.Parallel()

	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr failed: %v", err)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 512)

		for {
			n, clientAddr, readErr := conn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}

			if n < 12 {
				continue
			}

			if _, writeErr := conn.WriteToUDP(negativeAnswer(buf[:n]), clientAddr); writeErr != nil {
				return
			}
		}
	}()

	r, err := New(Config{
		Servers:    []string{conn.LocalAddr().String()},
		Timeout:    500 * time.Millisecond,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err = r.Resolve(ctx, "missing.example")

	var negative *resolver.NegativeTTLError
	if !errors.As(err, &negative) {
		t.Fatalf("Resolve() error = %v, want NegativeTTLError", err)
	}

	if negative.TTL != 60*time.Second {
		t.Fatalf("negative TTL = %v, want 60s", negative.TTL)
	}
}

// negativeAnswer turns query into an NXDOMAIN response with an SOA (RR TTL 300, MINIMUM 60).
func negativeAnswer(query []byte) []byte {
	resp := make([]byte, len(query))
	copy(resp, query)

	binary.BigEndian.PutUint16(resp[2:4], 0x8183) // QR|RD|RA, RCODE 3.
	binary.BigEndian.PutUint16(resp[8:10], 1)     // NSCOUNT.

	return append(resp, soaRecord(300, 60)...)
}

func soaRecord(soaTTL, minimum uint32) []byte {
	rdata := []byte{
		0x00,                   // MNAME: root.
		0x00,                   // RNAME: root.
		0x00, 0x00, 0x00, 0x01, // SERIAL.
		0x00, 0x00, 0x00, 0x02, // REFRESH.
		0x00, 0x00, 0x00, 0x03, // RETRY.
		0x00, 0x00, 0x00, 0x04, // EXPIRE.
		byte(minimum >> 24), byte(minimum >> 16), byte(minimum >> 8), byte(minimum), // MINIMUM.
	}

	rr := []byte{
		0x00,       // NAME: root.
		0x00, 0x06, // TYPE: SOA.
		0x00, 0x01, // CLASS: IN.
		byte(soaTTL >> 24), byte(soaTTL >> 16), byte(soaTTL >> 8), byte(soaTTL), // TTL.
		0x00, byte(len(rdata)), // RDLENGTH.
	}

	return append(rr, rdata...)
}
