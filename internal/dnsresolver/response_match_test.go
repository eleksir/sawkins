package dnsresolver

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"sawkins/internal/dnswire"
)

func TestResolveUDP_RejectsWrongID(t *testing.T) {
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

			// Echo the query with a different ID and the QR bit set. The question still matches,
			// so only the ID check can reject this response.
			resp := make([]byte, n)
			copy(resp, buf[:n])

			id := binary.BigEndian.Uint16(resp[0:2])
			binary.BigEndian.PutUint16(resp[0:2], id^0xFFFF)

			resp[2] |= 0x80

			if _, writeErr := conn.WriteToUDP(resp, clientAddr); writeErr != nil {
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

	_, err = r.Resolve(ctx, "example.com")
	if !errors.Is(err, dnswire.ErrResponseMismatch) {
		t.Fatalf("Resolve() error = %v, want ErrResponseMismatch", err)
	}
}
