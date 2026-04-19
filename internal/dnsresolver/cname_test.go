package dnsresolver

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"sawkins/internal/dnswire"
)

func TestResolveUDP_FollowsCNAMEOnly(t *testing.T) {
	t.Parallel()

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })

	go func() {
		buf := make([]byte, 512)

		for {
			n, addr, readErr := udpConn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}

			if response := cnameOnlyAnswer(buf[:n]); response != nil {
				_, _ = udpConn.WriteToUDP(response, addr)
			}
		}
	}()

	r, err := New(Config{
		Servers:    []string{udpConn.LocalAddr().String()},
		Timeout:    time.Second,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "www.example")
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}

	if len(result.A) != 1 {
		t.Fatalf("A records = %d, want 1 (CNAME-only answer must be followed)", len(result.A))
	}

	if !result.A[0].Addr.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Errorf("A address = %v, want 192.0.2.1", result.A[0].Addr)
	}
}

// cnameOnlyAnswer returns a CNAME-only answer for www.example and an A answer for cdn.example.
func cnameOnlyAnswer(query []byte) []byte {
	parsed := dnswire.ParseDomainName(query, 12)
	if !parsed.OK || parsed.Next+4 > len(query) {
		return nil
	}

	qtype := binary.BigEndian.Uint16(query[parsed.Next : parsed.Next+2])
	id := binary.BigEndian.Uint16(query[0:2])
	flags := uint16(dnswire.FlagQR)

	var answers []dnswire.RR

	switch parsed.Name {
	case "www.example":
		answers = []dnswire.RR{{
			Name:   parsed.Name,
			RType:  dnswire.TypeCNAME,
			RClass: dnswire.ClassIN,
			TTL:    60,
			RData:  dnswire.BuildName("cdn.example"),
		}}
	case "cdn.example":
		if qtype == dnswire.TypeA {
			answers = []dnswire.RR{{
				Name:   parsed.Name,
				RType:  dnswire.TypeA,
				RClass: dnswire.ClassIN,
				TTL:    60,
				RData:  []byte{192, 0, 2, 1},
			}}
		}
	}

	question := []dnswire.Question{{Name: parsed.Name, QType: qtype, QClass: dnswire.ClassIN}}

	return dnswire.BuildPacket(id, flags, question, answers)
}
