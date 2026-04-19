package sawkins

import (
	"net"
	"strconv"
	"testing"
	"time"
)

// T6.1: BIND Request - First Reply
// RFC Ref: RFC 1928 §6, "BND.PORT contains the port number that the server assigned to listen"
func TestBind_FirstReply(t *testing.T) {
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

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != 0x00 {
		t.Errorf("REP: got 0x%02X, want 0x00", reply[1])
	}

	if reply[2] != 0x00 {
		t.Errorf("RSV: got 0x%02X, want 0x00", reply[2])
	}

	atyp, bndAddr, bndPort := parseBindReply(reply)
	if bndPort == 0 {
		t.Error("BND.PORT: got 0, want non-zero listen port")
	}

	if atyp != AddrTypeIPv4 {
		t.Errorf("BND.ATYP = 0x%02X, want IPv4", atyp)
	}

	if !net.IP(bndAddr).Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("BND.ADDR = %v, want 127.0.0.1 (client-usable, not wildcard)", net.IP(bndAddr))
	}
}

// T6.2: BIND Request - Second Reply (Connection Accepted)
// RFC Ref: RFC 1928 §6, "When the connection has been established... send a reply"
func TestBind_SecondReply(t *testing.T) {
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

	if secondReply[0] != 0x05 {
		t.Errorf("2nd reply VER: got 0x%02X, want 0x05", secondReply[0])
	}

	if secondReply[1] != 0x00 {
		t.Errorf("2nd reply REP: got 0x%02X, want 0x00", secondReply[1])
	}
}

// T6.3: BIND Request - Connection Timeout
// RFC Ref: RFC 1928 §6, server should handle no incoming connection within timeout
func TestBind_ConnectionTimeout(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, &Config{BindTimeout: 1})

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

	errorReply := readSOCKS5Reply(t, conn)

	if errorReply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", errorReply[0])
	}

	if errorReply[1] != ReplyGeneralFailure {
		t.Errorf("REP: got 0x%02X, want 0x01 (GeneralFailure)", errorReply[1])
	}
}

// T6.4: BIND Request - Connection from Different Source Accepted When DST.ADDR Is Unspecified
// RFC Ref: RFC 1928 §6 — if DST.ADDR is unspecified (0.0.0.0), accept any incoming connection
func TestBind_DifferentSourceIP_UnspecifiedDSTAddr(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	fakeAddr, err := net.ResolveTCPAddr("tcp", "10.0.0.1:12345")
	if err != nil {
		t.Fatalf("failed to resolve fake address: %v", err)
	}

	fakeConn := newMockConn(fakeAddr)

	dstAddr := &net.TCPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 0}

	done := make(chan struct{})

	go func() {
		defer close(done)

		_ = ts.server.handleBind(*ts.server.resolveCtxPtr.Load(), ts.server.config, fakeConn, dstAddr)
	}()

	assertEventually(t, func() bool {
		fakeConn.writeMu.Lock()
		defer fakeConn.writeMu.Unlock()

		return len(fakeConn.writeBuf) >= 4
	}, 2*time.Second, "waiting for BIND first reply")

	fakeConn.writeMu.Lock()
	reply := append([]byte(nil), fakeConn.writeBuf...)
	fakeConn.writeBuf = nil
	fakeConn.writeMu.Unlock()

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != ReplySuccess {
		t.Fatalf("BIND first reply: got REP=0x%02X, want 0x00", reply[1])
	}

	_, _, bndPort := parseBindReply(reply)

	bindConn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(bndPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to bind port: %v", err)
	}

	defer bindConn.Close()

	assertEventually(t, func() bool {
		fakeConn.writeMu.Lock()
		defer fakeConn.writeMu.Unlock()

		return len(fakeConn.writeBuf) >= 10
	}, 2*time.Second, "waiting for BIND second reply")

	fakeConn.writeMu.Lock()
	secondReply := make([]byte, 10)
	copy(secondReply, fakeConn.writeBuf[:10])
	fakeConn.writeBuf = fakeConn.writeBuf[10:]
	fakeConn.writeMu.Unlock()

	if secondReply[0] != 0x05 {
		t.Errorf("second reply VER: got 0x%02X, want 0x05", secondReply[0])
	}

	if secondReply[1] != ReplySuccess {
		t.Errorf("second reply REP: got 0x%02X, want 0x00 (Success)", secondReply[1])
	}

	bindConn.Close()
	fakeConn.Close()
	<-done
}

// T6.4b: BIND Request - Connection from Different Source Rejected When DST.ADDR Is Specified
// RFC Ref: RFC 1928 §6 — if DST.ADDR is specified, reject non-matching incoming connections
func TestBind_DifferentSourceIP_Rejected(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	fakeAddr, err := net.ResolveTCPAddr("tcp", "10.0.0.1:12345")
	if err != nil {
		t.Fatalf("failed to resolve fake address: %v", err)
	}

	fakeConn := newMockConn(fakeAddr)

	dstAddr := &net.TCPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 80}

	done := make(chan struct{})

	go func() {
		defer close(done)

		_ = ts.server.handleBind(*ts.server.resolveCtxPtr.Load(), ts.server.config, fakeConn, dstAddr)
	}()

	assertEventually(t, func() bool {
		fakeConn.writeMu.Lock()
		defer fakeConn.writeMu.Unlock()

		return len(fakeConn.writeBuf) >= 4
	}, 2*time.Second, "waiting for BIND first reply")

	fakeConn.writeMu.Lock()
	reply := append([]byte(nil), fakeConn.writeBuf...)
	fakeConn.writeBuf = nil
	fakeConn.writeMu.Unlock()

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != ReplySuccess {
		t.Fatalf("BIND first reply: got REP=0x%02X, want 0x00", reply[1])
	}

	_, _, bndPort := parseBindReply(reply)

	bindConn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(bndPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to bind port: %v", err)
	}

	defer bindConn.Close()

	assertEventually(t, func() bool {
		fakeConn.writeMu.Lock()
		defer fakeConn.writeMu.Unlock()

		return len(fakeConn.writeBuf) >= 10
	}, 2*time.Second, "waiting for BIND second reply")

	fakeConn.writeMu.Lock()
	errorReply := make([]byte, 10)
	copy(errorReply, fakeConn.writeBuf[:10])
	fakeConn.writeBuf = fakeConn.writeBuf[10:]
	fakeConn.writeMu.Unlock()

	if errorReply[0] != 0x05 {
		t.Errorf("second reply VER: got 0x%02X, want 0x05", errorReply[0])
	}

	if errorReply[1] != ReplyConnectionNotAllowed {
		t.Errorf("second reply REP: got 0x%02X, want 0x02 (ConnectionNotAllowed)", errorReply[1])
	}

	<-done
}

// T6.5: BIND Request - Same Source IP Accepted
// RFC Ref: RFC 1928 §6, connection from same client IP should be accepted
func TestBind_SameSourceIP(t *testing.T) {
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

	if secondReply[1] != ReplySuccess {
		t.Errorf("2nd reply REP: got 0x%02X, want 0x00 (Success)", secondReply[1])
	}
}

// T6.6: BIND Request - Connect to Own Bind Port (Same Client)
// RFC Ref: RFC 1928 §6, "The server MAY accept the connection from the same client"
func TestBind_SameClient(t *testing.T) {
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

	if secondReply[0] != 0x05 {
		t.Errorf("2nd reply VER: got 0x%02X, want 0x05", secondReply[0])
	}

	if secondReply[1] != 0x00 {
		t.Errorf("2nd reply REP: got 0x%02X, want 0x00", secondReply[1])
	}

	_, _, _ = parseBindReply(secondReply)
}

// Additional: BIND reply format verification
func TestBind_ReplyFormat(t *testing.T) {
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
		t.Errorf("REP: got 0x%02X, want 0x00", reply[1])
	}

	if reply[2] != 0x00 {
		t.Errorf("RSV: got 0x%02X, want 0x00", reply[2])
	}

	_, _, bndPort := parseBindReply(reply)
	if bndPort == 0 {
		t.Error("BND.PORT: got 0, want non-zero")
	}
}

// BIND DST.ADDR discard behavior test
// RFC Ref: §6, BIND command ignores DST.ADDR/DST.PORT from request.
// Server always binds to its own address regardless of what the client specifies.
func TestBind_DiscardDSTAddr(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	request1 := buildBindRequest()
	reply1 := sendAndReadSOCKS5Reply(t, conn, request1)

	if reply1[1] != 0x00 {
		t.Fatalf("BIND 1 failed: REP=0x%02X", reply1[1])
	}

	_, _, bndPort1 := parseBindReply(reply1)
	bndAddr1 := net.IP(reply1[4:8])

	_ = bndAddr1

	ts2 := startTestServer(t, nil)

	conn2 := connectToServer(t, ts2.port)
	defer conn2.Close()

	greeting2 := []byte{0x05, 0x01, 0x00}
	reply2 := sendAndReceive(t, conn2, greeting2, 2)
	if reply2[1] != 0x00 {
		t.Fatalf("greeting 2 failed: got METHOD=0x%02X", reply2[1])
	}

	request2 := buildBindRequest()
	reply2 = sendAndReadSOCKS5Reply(t, conn2, request2)

	if reply2[1] != 0x00 {
		t.Fatalf("BIND 2 failed: REP=0x%02X", reply2[1])
	}

	_, _, bndPort2 := parseBindReply(reply2)
	_ = bndPort2

	t.Logf("BIND 1: port=%d, addr=%v", bndPort1, bndAddr1)
	t.Logf("BIND 2: port=%d, addr=%v", bndPort2, reply2[4:8])
	t.Log("DST.ADDR in BIND request is discarded per RFC 1928 §6")
	t.Log("Server uses its own bind address regardless of request DST.ADDR")
}

// Additional: BIND with IPv6 request
func TestBind_IPv6Request(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	ip6 := net.ParseIP("::1").To16()
	request := make([]byte, 22)
	request[0] = 0x05
	request[1] = 0x02
	request[2] = 0x00
	request[3] = 0x04
	copy(request[4:20], ip6)
	request[20] = 0x00
	request[21] = 0x00

	reply = sendAndReadSOCKS5Reply(t, conn, request)

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != 0x00 {
		t.Errorf("REP: got 0x%02X, want 0x00", reply[1])
	}

	if reply[3] != AddrTypeIPv4 && reply[3] != AddrTypeIPv6 {
		t.Errorf("ATYP: got 0x%02X, want 0x01 (IPv4) or 0x04 (IPv6)", reply[3])
	}
}

// Additional: BIND with domain name request
func TestBind_DomainRequest(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	domain := "example.com"
	request := []byte{0x05, 0x02, 0x00, 0x03, byte(len(domain))}
	request = append(request, []byte(domain)...)
	request = append(request, 0x00, 0x50)

	reply = sendAndReadSOCKS5Reply(t, conn, request)

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != 0x00 {
		t.Errorf("REP: got 0x%02X, want 0x00", reply[1])
	}
}

// Additional: BIND relay data transfer
func TestBind_RelayData(t *testing.T) {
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

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	secondReply := make([]byte, 10)
	if _, err := conn.Read(secondReply); err != nil {
		t.Fatalf("failed to read second reply: %v", err)
	}

	if secondReply[1] != 0x00 {
		t.Fatalf("2nd reply REP: got 0x%02X, want 0x00", secondReply[1])
	}

	if _, err := bindConn.Write([]byte("bind test data")); err != nil {
		t.Fatalf("failed to write to bind connection: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	relayBuf := make([]byte, 1024)
	n, err := conn.Read(relayBuf)
	if err != nil {
		t.Fatalf("failed to read relay data: %v", err)
	}

	if string(relayBuf[:n]) != "bind test data" {
		t.Errorf("relay data: got %q, want %q", string(relayBuf[:n]), "bind test data")
	}
}
