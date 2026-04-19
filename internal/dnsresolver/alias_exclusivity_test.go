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

// TestResolveUDP_RejectsAliasExclusiveAnswer covers F-97 / R2181-003 end to end: a response whose
// owner has both a CNAME and an A record must fail the resolution, not return the address.
func TestResolveUDP_RejectsAliasExclusiveAnswer(t *testing.T) {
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

			if response := aliasExclusiveAnswer(buf[:n]); response != nil {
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

	_, err = r.Resolve(ctx, "www.example")
	if !errors.Is(err, dnswire.ErrAliasExclusive) {
		t.Fatalf("Resolve() error = %v, want ErrAliasExclusive", err)
	}
}

// aliasExclusiveAnswer answers every www.example query with a CNAME and an A record at the same owner.
func aliasExclusiveAnswer(query []byte) []byte {
	parsed := dnswire.ParseDomainName(query, 12)
	if !parsed.OK || parsed.Next+4 > len(query) || parsed.Name != "www.example" {
		return nil
	}

	qtype := binary.BigEndian.Uint16(query[parsed.Next : parsed.Next+2])
	id := binary.BigEndian.Uint16(query[0:2])

	target := dnswire.BuildName("target.example")
	if target == nil {
		return nil
	}

	answers := []dnswire.RR{
		{Name: parsed.Name, RType: dnswire.TypeCNAME, RClass: dnswire.ClassIN, TTL: 60, RData: target},
		{Name: parsed.Name, RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 60, RData: []byte{192, 0, 2, 1}},
	}

	question := []dnswire.Question{{Name: parsed.Name, QType: qtype, QClass: dnswire.ClassIN}}

	return dnswire.BuildPacket(id, dnswire.FlagQR, question, answers)
}
