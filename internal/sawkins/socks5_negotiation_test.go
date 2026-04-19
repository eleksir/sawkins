package sawkins

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestNegotiation_FragmentedGreeting(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	// Send VER in one segment, then NMETHODS+METHODS in a second one. The server must not treat a
	// one-byte first read as an incomplete greeting.
	if _, err := conn.Write([]byte{ProtocolVersion}); err != nil {
		t.Fatalf("write version failed: %v", err)
	}

	time.Sleep(20 * time.Millisecond)

	if _, err := conn.Write([]byte{0x01, MethodNoAuth}); err != nil {
		t.Fatalf("write methods failed: %v", err)
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read method selection failed: %v", err)
	}

	if reply[0] != ProtocolVersion || reply[1] != MethodNoAuth {
		t.Fatalf("reply = % X, want 05 00", reply)
	}
}

func TestNegotiation_NoCredentialsRejectsUserPassOnly(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	// The server has no credentials configured, so it cannot accept method 0x02. It must reply FF
	// rather than selecting a method whose sub-negotiation is guaranteed to fail.
	reply := sendAndReceive(t, conn, []byte{ProtocolVersion, 0x01, MethodUsernamePassword}, 2)

	if reply[0] != ProtocolVersion || reply[1] != MethodNoAcceptable {
		t.Fatalf("reply = % X, want 05 FF", reply)
	}
}
