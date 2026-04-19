package sawkins

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"sawkins/internal/dnsclient"
	"sawkins/internal/dnswire"
)

// Campaign 15 F-150 regression: RFC 1928 allows a domain DST.ADDR of 1..255 octets. The fragment
// worker must bound a datagram by its actual header (5+domainLen+2), not by a fixed 10/11 octets,
// so one- to three-octet domain targets are forwarded.
func TestUDPAssociate_ShortDomainTargetIsForwarded(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
	dnsServer := newFakeADNS(t)

	res, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{dnsServer.String()},
		Timeout:       2 * time.Second,
		MaxRetries:    1,
	})
	if err != nil {
		t.Fatalf("dnsclient.New: %v", err)
	}

	t.Cleanup(func() { _ = res.Close() })

	ts := startServerWithResolver(t, &Config{
		Listen:         "127.0.0.1",
		Port:           0,
		ResolveTimeout: 2,
		IdleTimeout:    defaultIdleTimeout,
		DNSMaxRetries:  intPtr(0),
	}, res)

	control := connectToServer(t, ts.port)
	defer control.Close()

	greeting := sendAndReceive(t, control, []byte{0x05, 0x01, 0x00}, 2)
	if greeting[0] != ProtocolVersion || greeting[1] != MethodNoAuth {
		t.Fatalf("greeting reply = % x, want 05 00", greeting)
	}

	associateReply := sendAndReadSOCKS5Reply(t, control, buildUDPAssociateRequest())
	if associateReply[1] != ReplySuccess {
		t.Fatalf("UDP ASSOCIATE REP = 0x%02X, want 0x00", associateReply[1])
	}

	_, bindAddr, bindPort := parseBindReply(associateReply)
	if bindAddr == nil {
		t.Fatalf("UDP ASSOCIATE reply has no BND.ADDR: % x", associateReply)
	}

	client, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(bindPort)})
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer client.Close()

	for _, name := range []string{"x", "xy", "xyz"} {
		t.Run("domain="+name, func(t *testing.T) {
			// A zero-length payload keeps the datagram at 8..10 octets, below the old 11-octet guard.
			packet := []byte{0x00, 0x00, 0x00, AddrTypeDomain, byte(len(name))}
			packet = append(packet, name...)
			packet = append(packet, byte(echoPort>>8), byte(echoPort&0xFF))

			if _, err := client.Write(packet); err != nil {
				t.Fatalf("send datagram: %v", err)
			}

			if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}

			buf := make([]byte, 64)

			n, err := client.Read(buf)
			if err != nil {
				t.Fatalf("no relayed response for a %d-octet domain target: %v", len(name), err)
			}

			wantLen := 5 + len(name) + 2

			if n != wantLen {
				t.Fatalf("relayed length = %d, want %d (header only, empty payload)", n, wantLen)
			}

			if buf[0] != 0 || buf[1] != 0 || buf[2] != 0 || buf[3] != AddrTypeDomain {
				t.Errorf("relayed header = % x, want 00 00 00 03", buf[:4])
			}
		})
	}
}

// newFakeADNS starts a UDP DNS responder that answers every A query with 127.0.0.1 and every other
// query with an empty NOERROR answer.
func newFakeADNS(t *testing.T) *net.UDPAddr {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen fake DNS: %v", err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 512)

		for {
			n, client, readErr := conn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}

			if resp := fakeDNSResponse(buf[:n]); resp != nil {
				_, _ = conn.WriteToUDP(resp, client)
			}
		}
	}()

	return conn.LocalAddr().(*net.UDPAddr)
}

func fakeDNSResponse(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}

	parsed := dnswire.ParseDomainName(query, 12)
	if !parsed.OK || parsed.Next+4 > len(query) {
		return nil
	}

	questionEnd := parsed.Next + 4
	qtype := binary.BigEndian.Uint16(query[parsed.Next : parsed.Next+2])

	resp := make([]byte, questionEnd)
	copy(resp, query[:questionEnd])

	resp[2] = 0x81 // QR|RD.
	resp[3] = 0x80 // RA, RCODE 0.

	answerCount := 0
	if qtype == dnswire.TypeA {
		answerCount = 1
	}

	binary.BigEndian.PutUint16(resp[6:8], uint16(answerCount))
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	if answerCount == 0 {
		return resp
	}

	return append(resp,
		0xC0, 0x0C, // NAME: pointer to the question.
		0x00, 0x01, // TYPE A.
		0x00, 0x01, // CLASS IN.
		0x00, 0x00, 0x00, 0x3C, // TTL 60.
		0x00, 0x04, // RDLENGTH.
		127, 0, 0, 1,
	)
}
