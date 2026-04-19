package dnsresolver

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"sawkins/internal/dnswire"
)

func TestResolveUDP_TCFallsBackToTCP(t *testing.T) {
	t.Parallel()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })

	udpAddr, err := net.ResolveUDPAddr("udp", tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("ResolveUDPAddr failed: %v", err)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })

	var tcpQueries atomic.Int32

	go func() {
		buf := make([]byte, 512)

		for {
			n, clientAddr, readErr := udpConn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}

			response := answerFor(buf[:n], true)
			if response == nil {
				continue
			}

			if _, writeErr := udpConn.WriteToUDP(response, clientAddr); writeErr != nil {
				return
			}
		}
	}()

	go func() {
		for {
			conn, acceptErr := tcpLn.Accept()
			if acceptErr != nil {
				return
			}

			go func() {
				defer func() { _ = conn.Close() }()

				header := make([]byte, 2)
				if _, readErr := io.ReadFull(conn, header); readErr != nil {
					return
				}

				msg := make([]byte, binary.BigEndian.Uint16(header))
				if _, readErr := io.ReadFull(conn, msg); readErr != nil {
					return
				}

				tcpQueries.Add(1)

				framed, frameErr := dnswire.EncodeLengthPrefixed(answerFor(msg, false))
				if frameErr != nil {
					return
				}

				_, _ = conn.Write(framed)
			}()
		}
	}()

	r, err := New(Config{
		Servers:    []string{tcpLn.Addr().String()},
		Timeout:    time.Second,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}

	if len(result.A) != 1 && len(result.AAAA) != 1 {
		t.Fatalf("expected at least one address, got A=%d AAAA=%d", len(result.A), len(result.AAAA))
	}

	if tcpQueries.Load() == 0 {
		t.Fatal("expected the truncated UDP response to trigger a TCP retry")
	}
}

// answerFor builds a response for query. When tc is true the response is an empty, truncated answer;
// otherwise it carries one A or AAAA record matching the query type.
func answerFor(query []byte, tc bool) []byte {
	parsed := dnswire.ParseDomainName(query, 12)
	if !parsed.OK {
		return nil
	}

	next := parsed.Next
	if next+4 > len(query) {
		return nil
	}

	id := binary.BigEndian.Uint16(query[0:2])
	qtype := binary.BigEndian.Uint16(query[next : next+2])

	flags := uint16(dnswire.FlagQR)

	var answers []dnswire.RR

	if tc {
		flags |= dnswire.FlagTC
	} else {
		rdata := []byte{192, 0, 2, 1}
		if qtype == dnswire.TypeAAAA {
			rdata = net.ParseIP("2001:db8::1").To16()
		}

		answers = []dnswire.RR{{
			Name:   parsed.Name,
			RType:  qtype,
			RClass: dnswire.ClassIN,
			TTL:    300,
			RData:  rdata,
		}}
	}

	question := []dnswire.Question{{Name: parsed.Name, QType: qtype, QClass: dnswire.ClassIN}}

	return dnswire.BuildPacket(id, flags, question, answers)
}
