package sawkins

import (
	"net"
	"testing"
	"time"
)

// T5.1: CONNECT Request - IPv4
// RFC Ref: §4, ATYP=X'01', DST.ADDR=4 bytes, DST.PORT=2 bytes (big-endian)
func TestConnect_IPv4(t *testing.T) {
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
		t.Fatalf("CONNECT failed: REP=0x%02X, want 0x00", reply[1])
	}

	if reply[3] != AddrTypeIPv4 {
		t.Errorf("BND ATYP: got 0x%02X, want 0x01", reply[3])
	}

	testData := []byte("hello")
	sendBytes(t, conn, testData)

	response, err := waitForData(t, conn, 2*time.Second)
	if err != nil {
		t.Fatalf("failed to read echo: %v", err)
	}

	if string(response) != "hello" {
		t.Errorf("echo: got %q, want %q", string(response), "hello")
	}
}

// T5.2: CONNECT Request - IPv6
// RFC Ref: §4, ATYP=X'04', DST.ADDR=16 bytes
func TestConnect_IPv6(t *testing.T) {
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

	if reply[1] != 0x05 {
		t.Fatalf("expected connection refused, got REP=0x%02X", reply[1])
	}
}

// T5.3: CONNECT Request - DOMAIN NAME
// RFC Ref: §4, ATYP=X'03', first byte of DST.ADDR is length (1-255)
func TestConnect_DomainName(t *testing.T) {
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

	domain := "127.0.0.1"
	request := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	request = append(request, []byte(domain)...)
	request = append(request, byte(echoPort>>8), byte(echoPort&0xFF))

	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != 0x00 {
		t.Fatalf("CONNECT failed: REP=0x%02X, want 0x00", reply[1])
	}
}

// T5.4: CONNECT Request - Invalid VER
// RFC Ref: §4, VER field must be X'05'
func TestConnect_InvalidVersion(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "test",
		Password: "pass",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := buildAuthRequest("test", "pass")
	authReply := sendAndReceive(t, conn, authReq, 2)

	if authReply[1] != 0x00 {
		t.Fatalf("auth failed: STATUS=0x%02X", authReply[1])
	}

	request := []byte{0x04, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80}
	sendBytes(t, conn, request)

	assertConnectionClosed(t, conn)
}

// T5.5: CONNECT Request - Non-zero RSV
// RFC Ref: §4, "RSV Reserved field, must be X'00'"
func TestConnect_NonZeroRSV(t *testing.T) {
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
	request[2] = 0x01

	sendBytes(t, conn, request)

	assertConnectionClosed(t, conn)
}

// T5.6: CONNECT Request - Port 0
// RFC Ref: §4, DST.PORT is network byte order; port 0 is not a connectable destination, so the
// server must report a defined failure. The exact REP is OS-dependent (EADDRNOTAVAIL/ECONNREFUSED).
func TestConnect_PortZero(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildConnectRequest(net.ParseIP("127.0.0.1"), 0)
	reply = sendAndReceive(t, conn, request, 10)

	switch reply[1] {
	case ReplyGeneralFailure, ReplyNetworkUnreachable, ReplyHostUnreachable, ReplyConnectionRefused:
	default:
		t.Errorf("expected a defined failure REP, got REP=0x%02X", reply[1])
	}
}

// T5.7: CONNECT Request - Port 65535
// RFC Ref: §4, max port number
func TestConnect_MaxPort(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildConnectRequest(net.ParseIP("127.0.0.1"), 65535)
	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != 0x05 {
		t.Errorf("expected connection refused, got REP=0x%02X", reply[1])
	}
}

// T5.8: CONNECT Request - Domain Length 0
// RFC Ref: §4, domain length must be 1-255
func TestConnect_DomainLengthZero(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := []byte{0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50}
	sendBytes(t, conn, request)

	assertConnectionClosed(t, conn)
}

// T5.9: CONNECT Request - Domain Length 255
// RFC Ref: §4, max domain length. A 255-character domain cannot be a valid RFC 1035 name because
// its wire form exceeds 255 octets, so the request is rejected before resolution.
func TestConnect_DomainLengthMax(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	domain := "invalid."
	for len(domain) < 255 {
		domain += "x"
	}

	request := []byte{0x05, 0x01, 0x00, 0x03, 0xFF}
	request = append(request, []byte(domain[:255])...)
	request = append(request, 0x00, 0x50)

	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != ReplyAddressTypeNotSupported {
		t.Errorf("expected address type not supported, got REP=0x%02X", reply[1])
	}
}

// T5.10: CONNECT Request - Truncated Request
// RFC Ref: §4, minimum 10 bytes for IPv4
func TestConnect_TruncatedRequest(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0}
	sendBytes(t, conn, request)

	buf := make([]byte, 10)
	n := readWithTimeout(t, conn, buf, 2*time.Second)

	if n > 0 {
		t.Errorf("expected no reply, got %d bytes", n)
	}
}

// T5.12: CONNECT Request - TTL Expired
// RFC Ref: §6, "TTL expired" = X'06'
func TestConnect_TTLExpired(t *testing.T) {
	t.Parallel()

	t.Skip("TTL expired (X'06') cannot be reliably triggered in test environment")
}

// T5.13: CONNECT Request - DNS Resolution Failure
// RFC Ref: §4, server performs DNS for domain requests
func TestConnect_DNSFailure(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	domain := "invalid.example.com"
	request := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	request = append(request, []byte(domain)...)
	request = append(request, 0x00, 0x50)

	reply = sendAndReceive(t, conn, request, 10)

	if reply[1] != 0x04 {
		t.Errorf("expected host unreachable, got REP=0x%02X", reply[1])
	}
}

// T5.14: CONNECT Request - Successful Relay
// RFC Ref: §4, §6, after reply server relays data bidirectionally
func TestConnect_SuccessfulRelay(t *testing.T) {
	t.Parallel()

	echoPort := startEchoServer(t)
	ts := startTestServer(t, nil)

	conn := connectToEchoServer(t, ts, echoPort)
	defer conn.Close()

	testData := []byte("Hello, SOCKS5!")
	sendBytes(t, conn, testData)

	response, err := waitForData(t, conn, 2*time.Second)
	if err != nil {
		t.Fatalf("failed to read echo: %v", err)
	}

	if string(response) != "Hello, SOCKS5!" {
		t.Errorf("echo: got %q, want %q", string(response), "Hello, SOCKS5!")
	}
}

// T5.15: Unsupported Command
// RFC Ref: §6, "Command not supported" = X'07'
func TestConnect_UnsupportedCommand(t *testing.T) {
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
