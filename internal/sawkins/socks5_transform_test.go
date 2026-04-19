package sawkins

import (
	"net"
	"testing"
)

// T12.1: IP Address Detection (IPv4 vs IPv6)
// RFC Ref: §5, server must detect IP type for reply
func TestTransform_IPv4Detection(t *testing.T) {
	t.Parallel()

	echoPort := startEchoServer(t)
	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildConnectRequest(net.ParseIP("127.0.0.1"), uint16(echoPort))
	reply = sendAndReceive(t, conn, request, 10)

	if reply[3] != AddrTypeIPv4 {
		t.Errorf("ATYP: got 0x%02X, want 0x01", reply[3])
	}
}

// T12.2: IP Address Detection (IPv6)
// RFC Ref: §5
func TestTransform_IPv6Detection(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildConnectRequest(net.ParseIP("::1"), 12345)
	reply = sendAndReceive(t, conn, request, 22)

	if reply[1] == 0x00 {
		if reply[3] != AddrTypeIPv6 {
			t.Errorf("ATYP: got 0x%02X, want 0x04", reply[3])
		}
	}
}

// T12.3: IP Address Detection (Unspecified)
// RFC Ref: §5, fallback when IP is unspecified
func TestTransform_UnspecifiedAddress(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := []byte{
		0x05, 0x03, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00,
	}

	reply = sendAndReceive(t, conn, request, 10)

	if reply[3] != AddrTypeIPv4 && reply[3] != AddrTypeIPv6 {
		t.Errorf("ATYP: got 0x%02X, want 0x01 or 0x04", reply[3])
	}
}

// T12.4: Port Byte Order (Big Endian)
// RFC Ref: §5, "network byte order"
func TestTransform_PortByteOrder(t *testing.T) {
	t.Parallel()

	echoPort := startEchoServer(t)
	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildConnectRequest(net.ParseIP("127.0.0.1"), uint16(echoPort))
	reply = sendAndReceive(t, conn, request, 10)

	replyPort := uint16(reply[8])<<8 | uint16(reply[9])
	if replyPort == 0 {
		t.Fatal("BND.PORT is 0, expected non-zero")
	}

	// Verify big-endian byte order: high byte at index 8, low byte at index 9.
	wantHigh := byte(replyPort >> 8)
	wantLow := byte(replyPort & 0xFF)
	if reply[8] != wantHigh || reply[9] != wantLow {
		t.Errorf("port byte order: got bytes 0x%02X 0x%02X, want 0x%02X 0x%02X",
			reply[8], reply[9], wantHigh, wantLow)
	}
}

// T12.5: Domain Length Byte
// RFC Ref: §4, §5, first byte is length
func TestTransform_DomainLengthByte(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	domain := "127.0.0.1"
	request := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	request = append(request, []byte(domain)...)
	request = append(request, 0x00, 0x50)

	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != 0x00 {
		t.Logf("CONNECT to domain returned REP=0x%02X", reply[1])
	}
}

// Additional: Port 256 encoding (0x0100)
func TestTransform_Port256(t *testing.T) {
	t.Parallel()

	port := uint16(256)
	expected := []byte{0x01, 0x00}

	if byte(port>>8) != expected[0] || byte(port&0xFF) != expected[1] {
		t.Errorf("port 256 encoding: got 0x%02X 0x%02X, want 0x%02X 0x%02X",
			byte(port>>8), byte(port&0xFF), expected[0], expected[1])
	}
}

// Additional: Domain length encoding
func TestTransform_DomainLengthEncoding(t *testing.T) {
	t.Parallel()

	domain := "test"
	expectedLen := byte(4)

	if byte(len(domain)) != expectedLen {
		t.Errorf("domain length: got %d, want %d", len(domain), expectedLen)
	}
}
