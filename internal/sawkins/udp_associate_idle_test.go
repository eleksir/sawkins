package sawkins

import (
	"net"
	"testing"
	"time"
)

// TestUDPAssociate_ZeroIdleTimeoutKeepsAssociation covers F-154: a zero IdleTimeout is documented as
// "disabled" for a direct-API configuration. The control-connection monitor must not use its
// one-second probe as a close signal in that mode.
func TestUDPAssociate_ZeroIdleTimeoutKeepsAssociation(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)

	res := newTestResolver(t)
	ts := startServerWithResolver(t, &Config{
		Listen:         "127.0.0.1",
		Port:           0,
		ResolveTimeout: 1,
		IdleTimeout:    0,
		DNSMaxRetries:  intPtr(0),
	}, res)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := sendAndReceive(t, conn, []byte{0x05, 0x01, 0x00}, 2)
	if greeting[1] != MethodNoAuth {
		t.Fatalf("greeting reply = % x, want method 0x00", greeting)
	}

	reply := sendAndReadSOCKS5Reply(t, conn, buildUDPAssociateRequest())
	if reply[1] != ReplySuccess {
		t.Fatalf("UDP ASSOCIATE REP = 0x%02X, want 0x00", reply[1])
	}

	_, _, relayPort := parseBindReply(reply)

	udpConn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)})
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer udpConn.Close()

	roundTrip := func(payload string) {
		t.Helper()

		header := buildUDPRequestHeader(AddrTypeIPv4, net.ParseIP("127.0.0.1").To4(), uint16(echoPort), 0x00)
		packet := append(header, []byte(payload)...)

		if _, err := udpConn.Write(packet); err != nil {
			t.Fatalf("write datagram %q: %v", payload, err)
		}

		if err := udpConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("set read deadline: %v", err)
		}

		buf := make([]byte, 1024)

		n, _, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read datagram %q: %v", payload, err)
		}

		if n < 11 || string(buf[10:n]) != payload {
			t.Fatalf("payload = %q, want %q", buf[10:n], payload)
		}
	}

	roundTrip("before")

	// The old monitor set a one-second read deadline when IdleTimeout was disabled and treated the
	// resulting timeout as the control connection closing.
	time.Sleep(1200 * time.Millisecond)

	roundTrip("after")
}
