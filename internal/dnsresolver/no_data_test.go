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

func TestResolveUDP_NODATACached(t *testing.T) {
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

			if _, writeErr := conn.WriteToUDP(noDataAnswer(buf[:n]), clientAddr); writeErr != nil {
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

	_, err = r.Resolve(ctx, "nodata.example")

	var negative *resolver.NegativeTTLError
	if !errors.As(err, &negative) {
		t.Fatalf("Resolve() error = %v, want NegativeTTLError", err)
	}

	if !errors.Is(err, resolver.ErrNoData) {
		t.Fatalf("Resolve() error = %v, want ErrNoData", err)
	}

	if negative.TTL != 60*time.Second {
		t.Fatalf("NODATA TTL = %v, want 60s", negative.TTL)
	}
}

// noDataAnswer turns query into a NOERROR response with no answers and an SOA (TTL 300, MINIMUM 60).
func noDataAnswer(query []byte) []byte {
	resp := make([]byte, len(query))
	copy(resp, query)

	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR|RD|RA, RCODE 0.
	binary.BigEndian.PutUint16(resp[8:10], 1)     // NSCOUNT.

	return append(resp, soaRecord(300, 60)...)
}
