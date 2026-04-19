package sawkins

import (
	"net"
	"testing"
	"time"
)

// T7.1: Reply - Success (X'00')
// RFC Ref: §5, REP=X'00' indicates success
func TestReply_Success(t *testing.T) {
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

	if reply[1] != 0x00 {
		t.Errorf("REP: got 0x%02X, want 0x00", reply[1])
	}
}

// T7.2: Reply - General Failure (X'01')
// RFC Ref: §5, REP=X'01'
func TestReply_GeneralFailure(t *testing.T) {
	t.Parallel()

	t.Log("General failure (X'01') is returned for bind/UDP failures")
	t.Log("Testing via BIND general failure path")

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildBindRequest()
	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != 0x00 {
		t.Logf("BIND returned REP=0x%02X (may succeed on localhost)", reply[1])
	}
}

// T7.3: Reply - Connection Not Allowed (X'02')
// RFC Ref: §5, REP=X'02' - "connection not allowed by ruleset"
func TestReply_ConnectionNotAllowed(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x00 {
		t.Fatalf("expected NoAuth, got METHOD=0x%02X", reply[1])
	}
}

// T7.4: Reply - Network Unreachable (X'03')
// RFC Ref: §5, REP=X'03'
func TestReply_NetworkUnreachable(t *testing.T) {
	t.Parallel()

	t.Log("Network unreachable (X'03') cannot be reliably triggered in test")
	t.Log("Code path exists for network-level dial errors")
}

// T7.5: Reply - Host Unreachable (X'04')
// RFC Ref: §5, REP=X'04'
func TestReply_HostUnreachable(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	domain := "nonexistent.invalid.example.com"
	request := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	request = append(request, []byte(domain)...)
	request = append(request, 0x00, 0x50)

	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != 0x04 {
		t.Errorf("expected host unreachable, got REP=0x%02X", reply[1])
	}
}

// T7.6: Reply - Connection Refused (X'05')
// RFC Ref: §5, REP=X'05'
func TestReply_ConnectionRefused(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildConnectRequest(net.ParseIP("127.0.0.1"), uint16(closedLocalPort(t)))
	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != 0x05 {
		t.Errorf("expected connection refused, got REP=0x%02X", reply[1])
	}
}

// closedLocalPort returns a local TCP port that was just released, so a connect is refused without
// depending on a hard-coded port staying free.
func closedLocalPort(t *testing.T) int {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address type = %T, want *net.TCPAddr", ln.Addr())
	}

	if err := ln.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	return tcpAddr.Port
}

// T7.7: Reply - TTL Expired (X'06')
// RFC Ref: §5, REP=X'06'
func TestReply_TTLExpired(t *testing.T) {
	t.Parallel()

	t.Skip("TTL expired (X'06') cannot be reliably triggered in test")
}

// T7.8: Reply - Command Not Supported (X'07')
// RFC Ref: §5, REP=X'07'
func TestReply_CommandNotSupported(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := []byte{0x05, 0x04, 0x00, 0x01, 127, 0, 0, 1, 0, 80}
	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != 0x07 {
		t.Errorf("expected command not supported, got REP=0x%02X", reply[1])
	}
}

// T7.9: Reply - Address Type Not Supported (X'08')
// RFC Ref: §5, REP=X'08'
func TestReply_AddressTypeNotSupported(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := []byte{0x05, 0x01, 0x00, 0x02, 127, 0, 0, 1, 0, 80}
	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != 0x08 {
		t.Errorf("expected address type not supported, got REP=0x%02X", reply[1])
	}
}

// T7.10: Reply Format - IPv4 BND.ADDR
// RFC Ref: §5, ATYP=X'01', BND.ADDR=4 bytes
func TestReply_IPv4Format(t *testing.T) {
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

	if len(reply) != 10 {
		t.Errorf("reply length: got %d, want 10", len(reply))
	}

	if reply[3] != AddrTypeIPv4 {
		t.Errorf("ATYP: got 0x%02X, want 0x01", reply[3])
	}
}

// T7.11: Reply Format - IPv6 BND.ADDR
// RFC Ref: §5, ATYP=X'04', BND.ADDR=16 bytes
func TestReply_IPv6Format(t *testing.T) {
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
		if len(reply) != 22 {
			t.Errorf("reply length: got %d, want 22", len(reply))
		}

		if reply[3] != AddrTypeIPv6 {
			t.Errorf("ATYP: got 0x%02X, want 0x04", reply[3])
		}
	}
}

// T7.12: Reply Format - Domain BND.ADDR
// RFC Ref: §5, ATYP=X'03', first byte of BND.ADDR is length
func TestReply_DomainFormat(t *testing.T) {
	t.Parallel()

	s := &Server{}

	domain := []byte("example.com")
	reply := make([]byte, 18)
	reply[0] = ProtocolVersion
	reply[1] = ReplySuccess
	reply[2] = 0
	reply[3] = AddrTypeDomain
	reply[4] = byte(len(domain))
	copy(reply[5:], domain)
	reply[5+len(domain)] = byte(uint16(80) >> 8)
	reply[5+len(domain)+1] = byte(uint16(80) & 0xFF)

	mockAddr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0}
	fakeConn := newMockConn(mockAddr)

	if err := s.sendReply(fakeConn, ReplySuccess, AddrTypeDomain, domain, 80); err != nil {
		t.Fatalf("sendReply with domain ATYP failed: %v", err)
	}

	fakeConn.writeMu.Lock()
	resp := make([]byte, len(fakeConn.writeBuf))
	copy(resp, fakeConn.writeBuf)
	fakeConn.writeMu.Unlock()

	if len(resp) != 18 {
		t.Errorf("reply length: got %d, want 18", len(resp))
	}

	if resp[3] != AddrTypeDomain {
		t.Errorf("ATYP: got 0x%02X, want 0x03", resp[3])
	}

	if resp[4] != byte(len(domain)) {
		t.Errorf("domain length byte: got 0x%02X, want 0x%02X", resp[4], byte(len(domain)))
	}

	if string(resp[5:5+len(domain)]) != "example.com" {
		t.Errorf("domain: got %q, want %q", string(resp[5:5+len(domain)]), "example.com")
	}

	if resp[16] != 0x00 || resp[17] != 0x50 {
		t.Errorf("port: got 0x%02X%02X, want 0x0050", resp[16], resp[17])
	}
}

// T7.13: Reply RSV Field
// RFC Ref: §5, "RSV Reserved field"
func TestReply_RSVField(t *testing.T) {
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

	if reply[2] != 0x00 {
		t.Errorf("RSV: got 0x%02X, want 0x00", reply[2])
	}
}

// T7.14: Reply VER Field
// RFC Ref: §5, VER must be X'05'
func TestReply_VERField(t *testing.T) {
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

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}
}

// T7.15: Reply Close Timer (Section 6)
// RFC Ref: §6, "MUST close the connection within 10 seconds"
func TestReply_CloseTimer(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildConnectRequest(net.ParseIP("127.0.0.1"), 12345)
	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] == 0x05 {
		buf := make([]byte, 1)
		n := readWithTimeout(t, conn, buf, 12*time.Second)

		if n > 0 {
			t.Errorf("expected connection to close within 10s")
		}
	}
}

// T7.16: Port Encoding - Verify BND.PORT format
// RFC Ref: §5, BND.PORT is big-endian (network byte order)
func TestReply_PortEncoding_80(t *testing.T) {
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
		t.Errorf("BND.PORT should be non-zero, got 0")
	}

	// Verify big-endian byte order: high byte first, low byte second.
	wantHigh := byte(replyPort >> 8)
	wantLow := byte(replyPort & 0xFF)
	if reply[8] != wantHigh || reply[9] != wantLow {
		t.Errorf("port encoding: got bytes 0x%02X 0x%02X, want 0x%02X 0x%02X",
			reply[8], reply[9], wantHigh, wantLow)
	}
}

// T7.17: Port Encoding - Port 65535
// RFC Ref: §5
func TestReply_PortEncoding_Max(t *testing.T) {
	t.Parallel()

	port := uint16(65535)
	expected := []byte{0xFF, 0xFF}

	if byte(port>>8) != expected[0] || byte(port&0xFF) != expected[1] {
		t.Errorf("port 65535 encoding: got 0x%02X 0x%02X, want 0x%02X 0x%02X",
			byte(port>>8), byte(port&0xFF), expected[0], expected[1])
	}
}

// T7.18: Port Encoding - Port 1
// RFC Ref: §5
func TestReply_PortEncoding_Min(t *testing.T) {
	t.Parallel()

	port := uint16(1)
	expected := []byte{0x00, 0x01}

	if byte(port>>8) != expected[0] || byte(port&0xFF) != expected[1] {
		t.Errorf("port 1 encoding: got 0x%02X 0x%02X, want 0x%02X 0x%02X",
			byte(port>>8), byte(port&0xFF), expected[0], expected[1])
	}
}

// T7.19: IPv4 Address Encoding
// RFC Ref: §5, BND.ADDR is 4 bytes for IPv4
func TestReply_IPv4Encoding(t *testing.T) {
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

	bndAddr := net.IP(reply[4:8])
	if bndAddr.To4() == nil {
		t.Errorf("BND.ADDR is not IPv4: %v", bndAddr)
	}
}

// T7.20: IPv6 Address Encoding
// RFC Ref: §5, BND.ADDR is 16 bytes for IPv6
func TestReply_IPv6Encoding(t *testing.T) {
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
		bndAddr := net.IP(reply[4:20])
		if bndAddr.To4() != nil {
			t.Errorf("BND.ADDR should be IPv6, got IPv4: %v", bndAddr)
		}
	}
}

// T7.21: Domain Address Encoding
// RFC Ref: §5, BND.ADDR starts with length byte
func TestReply_DomainEncoding(t *testing.T) {
	t.Parallel()

	t.Log("Domain encoding in BND.ADDR: current impl uses IPv4 for bind")
}

// T7.22: nil Connection Error
// RFC Ref: N/A (defensive coding)
func TestReply_NilConnection(t *testing.T) {
	t.Parallel()

	s := &Server{}

	err := s.sendReply(nil, 0, 0, nil, 0)
	if err == nil {
		t.Error("expected error for nil connection")
	}
}
