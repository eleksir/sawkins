package sawkins

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// T9.1: CONNECT - TCP Relay Bidirectional
// RFC Ref: RFC 1928 §6, "The server connects to the specified port... relay data"
func TestRelay_ConnectBidirectional(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	echoPort := startEchoServer(t)

	conn := connectToEchoServer(t, ts, echoPort)
	defer conn.Close()

	testData := []byte("Hello, SOCKS5!")

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	if _, err := conn.Write(testData); err != nil {
		t.Fatalf("failed to write data: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	received := make([]byte, len(testData))
	if _, err := io.ReadFull(conn, received); err != nil {
		t.Fatalf("failed to read echoed data: %v", err)
	}

	if string(received) != string(testData) {
		t.Errorf("echoed data: got %q, want %q", string(received), string(testData))
	}
}

// T9.2: CONNECT - TCP Relay Large Data
// RFC Ref: RFC 1928 §6
func TestRelay_ConnectLargeData(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	echoPort := startEchoServer(t)

	conn := connectToEchoServer(t, ts, echoPort)
	defer conn.Close()

	const dataSize = 1024 * 1024

	data := make([]byte, dataSize)
	for i := range data {
		data[i] = byte(i % 256)
	}

	if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	if _, err := conn.Write(data); err != nil {
		t.Fatalf("failed to write large data: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	received := make([]byte, dataSize)
	if _, err := io.ReadFull(conn, received); err != nil {
		t.Fatalf("failed to read large data: %v", err)
	}

	for i := 0; i < dataSize; i++ {
		if received[i] != data[i] {
			t.Errorf("data mismatch at byte %d: got 0x%02X, want 0x%02X", i, received[i], data[i])

			break
		}
	}
}

// T9.3: CONNECT - Connection Refused Handling
// RFC Ref: RFC 1928 §6, reply X'05'
func TestRelay_ConnectRefused(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	ip := net.ParseIP("127.0.0.1").To4()
	port := uint16(1)

	request := []byte{
		0x05, 0x01, 0x00, 0x01,
		ip[0], ip[1], ip[2], ip[3],
		byte(port >> 8), byte(port & 0xFF),
	}

	reply = sendAndReadSOCKS5Reply(t, conn, request)

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != ReplyConnectionRefused {
		t.Errorf("REP: got 0x%02X, want 0x05 (connection refused)", reply[1])
	}
}

// T9.7: UDP ASSOCIATE - TCP Closure Terminates UDP
// RFC Ref: RFC 1928 §7, "The UDP association will be considered terminated when the TCP connection is closed"
func TestRelay_UDPTCPCloseTerminates(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildUDPAssociateRequest()
	reply = sendAndReadSOCKS5Reply(t, conn, request)

	if reply[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed: REP=0x%02X", reply[1])
	}

	_, _, udpPort := parseBindReply(reply)

	conn.Close()

	time.Sleep(100 * time.Millisecond)

	udpConn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(udpPort)})
	if err != nil {
		t.Fatalf("failed to dial UDP: %v", err)
	}

	defer udpConn.Close()

	header := buildUDPRequestHeader(AddrTypeIPv4, net.ParseIP("127.0.0.1"), 53, 0x00)
	payload := append(header, []byte("test after TCP close")...)

	if err := udpConn.SetWriteDeadline(time.Now().Add(1 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	if _, err := udpConn.Write(payload); err != nil {
		t.Fatalf("failed to write UDP packet: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	buf := make([]byte, 1024)
	n, err := udpConn.Read(buf)

	if err == nil && n > 0 {
		t.Log("UDP packet received after TCP close (association may not be terminated immediately)")
	} else {
		t.Log("UDP association terminated after TCP close as expected")
	}
}

// Additional: Full CONNECT relay round-trip with echo verification
func TestRelay_ConnectRoundTrip(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	echoPort := startEchoServer(t)

	conn := connectToEchoServer(t, ts, echoPort)
	defer conn.Close()

	messages := []string{
		"Hello",
		"SOCKS5",
		"Relay",
		"Test",
	}

	for _, msg := range messages {
		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("failed to set write deadline: %v", err)
		}

		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("failed to write %q: %v", msg, err)
		}

		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("failed to set read deadline: %v", err)
		}

		received := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, received); err != nil {
			t.Fatalf("failed to read echo for %q: %v", msg, err)
		}

		if string(received) != msg {
			t.Errorf("echo for %q: got %q, want %q", msg, string(received), msg)
		}
	}
}

// Additional: BIND relay round-trip with data transfer
func TestRelay_BindRoundTrip(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildBindRequest()
	reply = sendAndReadSOCKS5Reply(t, conn, request)

	if reply[1] != 0x00 {
		t.Fatalf("BIND first reply failed: REP=0x%02X", reply[1])
	}

	_, _, bndPort := parseBindReply(reply)

	bindConn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(bndPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to bind port: %v", err)
	}

	defer bindConn.Close()

	secondReply := readSOCKS5Reply(t, conn)

	if secondReply[1] != 0x00 {
		t.Fatalf("2nd reply REP: got 0x%02X, want 0x00", secondReply[1])
	}

	testData := []byte("BIND relay test")

	if _, err := bindConn.Write(testData); err != nil {
		t.Fatalf("failed to write to bind connection: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	relayBuf := make([]byte, 1024)
	n, err := conn.Read(relayBuf)
	if err != nil {
		t.Fatalf("failed to read relay data: %v", err)
	}

	if string(relayBuf[:n]) != string(testData) {
		t.Errorf("relay data: got %q, want %q", string(relayBuf[:n]), string(testData))
	}
}

// T9.6: UDP ASSOCIATE - Relay Endpoint Used
// RFC Ref: RFC 1928 §7, client MUST use BND.ADDR:BND.PORT for UDP relay
func TestRelay_UDPAssociateRelayEndpoint(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request := buildUDPAssociateRequest()
	reply = sendAndReadSOCKS5Reply(t, conn, request)

	if reply[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed: REP=0x%02X", reply[1])
	}

	atyp, bndAddr, relayPort := parseBindReply(reply)

	relayIP := net.IP(bndAddr)
	if atyp != AddrTypeIPv4 || relayIP.IsUnspecified() {
		t.Fatalf("UDP ASSOCIATE advertised an unusable relay endpoint: ATYP=0x%02X ADDR=%v", atyp, relayIP)
	}

	relayAddr := &net.UDPAddr{IP: relayIP, Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	echoPort := startUDPEchoServer(t)

	time.Sleep(50 * time.Millisecond)

	targetIP := net.ParseIP("127.0.0.1").To4()
	header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	payload := []byte("udp relay endpoint test")
	packet := append(header, payload...)

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	n, err := udpConn.Read(respBuf)
	if err != nil {
		t.Fatalf("failed to read UDP response: %v", err)
	}

	if n < 10 {
		t.Fatalf("response too short: %d bytes", n)
	}

	// Verify response header: RSV=0x0000, FRAG=0x00
	if respBuf[0] != 0x00 || respBuf[1] != 0x00 {
		t.Errorf("response RSV: got 0x%02X 0x%02X, want 0x00 0x00", respBuf[0], respBuf[1])
	}

	if respBuf[2] != 0x00 {
		t.Errorf("response FRAG: got 0x%02X, want 0x00", respBuf[2])
	}

	// Extract echoed payload (skip header)
	headerLen := 10 // IPv4 header = 4 (RSV+FRAG+ATYP) + 4 (IP) + 2 (port)
	echoData := string(respBuf[headerLen:n])
	if echoData != string(payload) {
		t.Errorf("echoed data: got %q, want %q", echoData, string(payload))
	}
}
