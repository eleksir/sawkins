package sawkins

import (
	"context"
	"fmt"
	"io"
	"net"
	"sawkins/internal/dnsclient"
	"sync"
	"testing"
	"time"
)

func intPtr(v int) *int { return &v }

// parseBindReply parses a SOCKS5 BIND/UDP ASSOCIATE reply and returns (atyp, addr, port).
func parseBindReply(reply []byte) (uint8, []byte, uint16) {
	if len(reply) < 4 {
		return 0, nil, 0
	}

	atyp := reply[3]

	var port uint16

	var addr []byte

	switch atyp {
	case AddrTypeIPv4:
		if len(reply) < 10 {
			return atyp, nil, 0
		}
		addr = reply[4:8]
		port = uint16(reply[8])<<8 | uint16(reply[9])
	case AddrTypeIPv6:
		if len(reply) < 22 {
			return atyp, nil, 0
		}
		addr = reply[4:20]
		port = uint16(reply[20])<<8 | uint16(reply[21])
	case AddrTypeDomain:
		if len(reply) < 5 {
			return atyp, nil, 0
		}
		addrLen := int(reply[4])
		if len(reply) < 5+addrLen+2 {
			return atyp, nil, 0
		}
		addr = reply[5 : 5+addrLen]
		port = uint16(reply[5+addrLen])<<8 | uint16(reply[5+addrLen+1])
	}

	return atyp, addr, port
}

// sendAndReadSOCKS5Reply sends a request and reads the full variable-length reply.
func sendAndReadSOCKS5Reply(t *testing.T, conn net.Conn, request []byte) []byte {
	t.Helper()

	sendBytes(t, conn, request)

	return readSOCKS5Reply(t, conn)
}

// readSOCKS5Reply reads a full SOCKS5 reply (variable length based on ATYP).
func readSOCKS5Reply(t *testing.T, conn net.Conn) []byte {
	t.Helper()

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatalf("failed to read reply header: %v", err)
	}

	var totalLen int

	switch header[3] {
	case AddrTypeIPv4:
		totalLen = 10
	case AddrTypeIPv6:
		totalLen = 22
	case AddrTypeDomain:
		addrLenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, addrLenBuf); err != nil {
			t.Fatalf("failed to read domain length: %v", err)
		}
		totalLen = 5 + int(addrLenBuf[0]) + 2
		header = append(header, addrLenBuf...)
	default:
		t.Fatalf("unknown ATYP: 0x%02X", header[3])
	}

	remainder := make([]byte, totalLen-len(header))
	if _, err := io.ReadFull(conn, remainder); err != nil {
		t.Fatalf("failed to read reply body: %v", err)
	}

	return append(header, remainder...)
}

// testServer holds a running test server instance.
type testServer struct {
	server *Server
	port   int
}

// startTestServer creates and starts a SOCKS5 server on a random port.
// Uses t.Cleanup() for automatic shutdown. Returns the server and port.
func startTestServer(t *testing.T, config *Config) *testServer {
	t.Helper()

	if config == nil {
		config = &Config{
			Listen:         "127.0.0.1",
			Port:           0,
			ResolveTimeout: 2,
			DNSMaxRetries:  intPtr(0), // Disable retries for faster tests
		}
	}

	if config.Listen == "" {
		config.Listen = "127.0.0.1"
	}

	dnsResolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       2 * time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("failed to create DNS resolver: %v", err)
	}

	server, err := NewServer(config, dnsResolver)
	if err != nil {
		dnsResolver.Close()
		t.Fatalf("failed to create server: %v", err)
	}

	lc := &net.ListenConfig{}

	ln, err := lc.Listen(context.Background(), "tcp", fmt.Sprintf("%s:%d", config.Listen, config.Port))
	if err != nil {
		dnsResolver.Close()
		t.Fatalf("failed to listen: %v", err)
	}

	server.ln = ln

	addr := ln.Addr().(*net.TCPAddr)

	ts := &testServer{
		server: server,
		port:   addr.Port,
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			server.addConnection(conn)
			go server.handleClient(conn)
		}
	}()

	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Logf("shutdown error: %v", err)
		}
		dnsResolver.Close()
	})

	return ts
}

// connectToServer dials the test server with a 2s timeout.
func connectToServer(t *testing.T, port int) net.Conn {
	t.Helper()

	dialer := net.Dialer{Timeout: 2 * time.Second}

	conn, err := dialer.DialContext(context.Background(), "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("failed to connect to server: %v", err)
	}

	return conn
}

// sendAndReceive writes request bytes and reads expectedLen response bytes.
func sendAndReceive(t *testing.T, conn net.Conn, request []byte, expectedLen int) []byte {
	t.Helper()

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	if _, err := conn.Write(request); err != nil {
		t.Fatalf("failed to write request: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	response := make([]byte, expectedLen)
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatalf("failed to read response (expected %d bytes): %v", expectedLen, err)
	}

	return response
}

// sendBytes writes request bytes without reading response.
func sendBytes(t *testing.T, conn net.Conn, request []byte) {
	t.Helper()

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	if _, err := conn.Write(request); err != nil {
		t.Fatalf("failed to write request: %v", err)
	}
}

// readWithTimeout reads up to len(buf) bytes with given timeout.
// Returns actual bytes read. Useful for timeout/close tests.
func readWithTimeout(t *testing.T, conn net.Conn, buf []byte, timeout time.Duration) int {
	t.Helper()

	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	n, err := conn.Read(buf)
	if err != nil {
		return n
	}

	return n
}

// assertConnectionClosed verifies connection is closed by attempting read.
func assertConnectionClosed(t *testing.T, conn net.Conn) {
	t.Helper()

	buf := make([]byte, 1)
	if err := conn.SetReadDeadline(time.Now().Add(1 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	n, err := conn.Read(buf)
	if n > 0 || err == nil {
		t.Errorf("expected connection to be closed, got %d bytes, err=%v", n, err)
	}
}

// startEchoServer creates a TCP echo server on a random port.
// Uses t.Cleanup() for automatic shutdown. Returns the port.
func startEchoServer(t *testing.T) int {
	t.Helper()

	lc := &net.ListenConfig{}

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start echo server: %v", err)
	}

	addr := ln.Addr().(*net.TCPAddr)

	var wg sync.WaitGroup

	wg.Add(1)

	go func() {
		defer wg.Done()

		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			go func(c net.Conn) {
				defer c.Close()

				buf := make([]byte, 4096)

				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}

					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})

	return addr.Port
}

// startUDPEchoServer creates a UDP echo server on a random port.
// Uses t.Cleanup() for automatic shutdown. Returns the port.
func startUDPEchoServer(t *testing.T) int {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("failed to start UDP echo server: %v", err)
	}

	addr := conn.LocalAddr().(*net.UDPAddr)

	done := make(chan struct{})

	go func() {
		defer close(done)

		buf := make([]byte, 65536)

		for {
			n, remoteAddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}

			if _, err := conn.WriteToUDP(buf[:n], remoteAddr); err != nil {
				return
			}
		}
	}()

	t.Cleanup(func() {
		conn.Close()
		<-done
	})

	return addr.Port
}

// connectToEchoServer connects through SOCKS5 to the echo server and returns the connection.
func connectToEchoServer(t *testing.T, ts *testServer, echoPort int) net.Conn {
	t.Helper()

	conn := connectToServer(t, ts.port)

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("greeting failed: got 0x%02X 0x%02X, want 0x05 0x00", reply[0], reply[1])
	}

	ip := net.ParseIP("127.0.0.1").To4()
	port := uint16(echoPort)

	request := []byte{
		0x05, 0x01, 0x00, 0x01,
		ip[0], ip[1], ip[2], ip[3],
		byte(port >> 8), byte(port & 0xFF),
	}

	reply = sendAndReceive(t, conn, request, 10)
	if reply[1] != 0x00 {
		t.Fatalf("CONNECT failed: REP=0x%02X, want 0x00", reply[1])
	}

	return conn
}

// buildAuthRequest creates a username/password auth request.
func buildAuthRequest(username, password string) []byte {
	buf := make([]byte, 0, 3+len(username)+1+len(password))
	buf = append(buf, 0x01)
	buf = append(buf, byte(len(username)))
	buf = append(buf, []byte(username)...)
	buf = append(buf, byte(len(password)))
	buf = append(buf, []byte(password)...)

	return buf
}

// buildConnectRequest creates a CONNECT request for given IP and port.
func buildConnectRequest(ip net.IP, port uint16) []byte {
	if ip.To4() != nil {
		ip4 := ip.To4()

		return []byte{
			0x05, 0x01, 0x00, 0x01,
			ip4[0], ip4[1], ip4[2], ip4[3],
			byte(port >> 8), byte(port & 0xFF),
		}
	}

	ip6 := ip.To16()
	req := make([]byte, 22)
	req[0] = 0x05
	req[1] = 0x01
	req[2] = 0x00
	req[3] = 0x04
	copy(req[4:20], ip6)
	req[20] = byte(port >> 8)
	req[21] = byte(port & 0xFF)

	return req
}

// buildBindRequest creates a BIND request.
func buildBindRequest() []byte {
	return []byte{
		0x05, 0x02, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00,
	}
}

// buildUDPAssociateRequest creates a UDP ASSOCIATE request.
func buildUDPAssociateRequest() []byte {
	return []byte{
		0x05, 0x03, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00,
	}
}

// buildUDPRequestHeader creates a UDP request header with given parameters.
func buildUDPRequestHeader(atyp uint8, dstIP net.IP, dstPort uint16, frag uint8) []byte {
	if atyp == AddrTypeIPv4 {
		ip4 := dstIP.To4()

		return []byte{
			0x00, 0x00, frag, 0x01,
			ip4[0], ip4[1], ip4[2], ip4[3],
			byte(dstPort >> 8), byte(dstPort & 0xFF),
		}
	}

	if atyp == AddrTypeIPv6 {
		ip6 := dstIP.To16()
		header := make([]byte, 22)
		header[0] = 0x00
		header[1] = 0x00
		header[2] = frag
		header[3] = 0x04
		copy(header[4:20], ip6)
		header[20] = byte(dstPort >> 8)
		header[21] = byte(dstPort & 0xFF)

		return header
	}

	return nil
}

// waitForData waits for data on connection with timeout.
// Returns data received, or error if timeout.
func waitForData(t *testing.T, conn net.Conn, timeout time.Duration) ([]byte, error) {
	t.Helper()

	buf := make([]byte, 4096)

	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}

	return buf[:n], nil
}

// assertEventually waits for condition to become true within timeout.
func assertEventually(t *testing.T, condition func() bool, timeout time.Duration, msg string) {
	t.Helper()

	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		if condition() {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("timeout waiting for condition: %s", msg)
}

// mockConn wraps a real net.Conn but overrides RemoteAddr for testing.
type mockConn struct {
	net.Conn
	remoteAddr net.Addr
	readCond   *sync.Cond
	writeBuf   []byte
	readBuf    []byte
	readPos    int
	writeMu    sync.Mutex
	readMu     sync.Mutex
	closed     bool
}

func (m *mockConn) RemoteAddr() net.Addr {
	return m.remoteAddr
}

func (m *mockConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

func (m *mockConn) Write(b []byte) (int, error) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()

	m.writeBuf = append(m.writeBuf, b...)

	return len(b), nil
}

func (m *mockConn) Read(b []byte) (int, error) {
	m.readMu.Lock()
	defer m.readMu.Unlock()

	for len(m.readBuf)-m.readPos == 0 && !m.closed {
		m.readCond.Wait()
	}

	if m.closed && len(m.readBuf)-m.readPos == 0 {
		return 0, io.EOF
	}

	n := copy(b, m.readBuf[m.readPos:])

	m.readPos += n

	return n, nil
}

func (m *mockConn) Close() error {
	m.readMu.Lock()
	defer m.readMu.Unlock()

	m.closed = true
	m.readCond.Broadcast()
	if m.Conn != nil {
		return m.Conn.Close()
	}

	return nil
}

func (m *mockConn) SetDeadline(t time.Time) error {
	if m.Conn != nil {
		return m.Conn.SetDeadline(t)
	}

	return nil
}

func (m *mockConn) SetReadDeadline(t time.Time) error {
	if m.Conn != nil {
		return m.Conn.SetReadDeadline(t)
	}

	return nil
}

func (m *mockConn) SetWriteDeadline(t time.Time) error {
	if m.Conn != nil {
		return m.Conn.SetWriteDeadline(t)
	}

	return nil
}

// newMockConn creates a mock connection with the given remote address.
func newMockConn(remoteAddr net.Addr) *mockConn {
	m := &mockConn{
		remoteAddr: remoteAddr,
	}

	m.readCond = sync.NewCond(&m.readMu)

	return m
}
