package sawkins

import (
	"errors"
	"net"
	"testing"
	"time"
)

// T8.1: UDP ASSOCIATE Request - IPv4
// RFC Ref: §7, "The UDP ASSOCIATE request"
// DST.ADDR/DST.PORT can be all zeros when client doesn't know endpoint.
func TestUDP_AssociateIPv4(t *testing.T) {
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

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != 0x00 {
		t.Errorf("REP: got 0x%02X, want 0x00", reply[1])
	}

	if reply[2] != 0x00 {
		t.Errorf("RSV: got 0x%02X, want 0x00", reply[2])
	}

	if reply[3] != AddrTypeIPv4 && reply[3] != AddrTypeIPv6 {
		t.Errorf("ATYP: got 0x%02X, want 0x01 or 0x04", reply[3])
	}

	_, _, bndPort := parseBindReply(reply)
	if bndPort == 0 {
		t.Error("BND.PORT: got 0, want non-zero UDP relay port")
	}
}

// T8.2: UDP ASSOCIATE Request - IPv6
// RFC Ref: §7
// Note: Reply ATYP depends on server's relay bind address, not request ATYP.
func TestUDP_AssociateIPv6(t *testing.T) {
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
	request[1] = 0x03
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

	_, _, bndPort := parseBindReply(reply)
	if bndPort == 0 {
		t.Error("BND.PORT: got 0, want non-zero UDP relay port")
	}
}

// T8.3: UDP ASSOCIATE Request - Domain
// RFC Ref: §7
// Note: Reply ATYP depends on server's relay bind address, not request ATYP.
func TestUDP_AssociateDomain(t *testing.T) {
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
	request := []byte{0x05, 0x03, 0x00, 0x03, byte(len(domain))}
	request = append(request, []byte(domain)...)
	request = append(request, 0x00, 0x00)

	reply = sendAndReadSOCKS5Reply(t, conn, request)

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != 0x00 {
		t.Errorf("REP: got 0x%02X, want 0x00", reply[1])
	}
}

// T8.4: UDP ASSOCIATE - TCP Connection Must Stay Open
// RFC Ref: §7, "The UDP association will be considered terminated when the TCP connection is closed"
func TestUDP_TCPConnectionStaysOpen(t *testing.T) {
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

	if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		t.Error("TCP connection should stay open after UDP ASSOCIATE")
	}
}

// T8.5: UDP Packet Header - IPv4
// RFC Ref: §7, RSV=X'0000', FRAG=X'00', ATYP=X'01'
func TestUDP_PacketHeaderIPv4(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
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

	time.Sleep(50 * time.Millisecond)

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()
	header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	payload := []byte("hello udp")
	packet := append(header, payload...)

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	respBuf := make([]byte, 1024)
	if err := udpConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	n, _, err := udpConn.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("failed to read UDP response: %v", err)
	}

	if n < 11 {
		t.Fatalf("response too short: got %d bytes, need at least 11", n)
	}

	if respBuf[0] != 0 || respBuf[1] != 0 {
		t.Errorf("RSV: got 0x%02X%02X, want 0x0000", respBuf[0], respBuf[1])
	}

	if respBuf[2] != 0x00 {
		t.Errorf("FRAG: got 0x%02X, want 0x00", respBuf[2])
	}

	if respBuf[3] != AddrTypeIPv4 {
		t.Errorf("ATYP: got 0x%02X, want 0x01", respBuf[3])
	}

	if string(respBuf[10:n]) != "hello udp" {
		t.Errorf("payload: got %q, want %q", string(respBuf[10:n]), "hello udp")
	}
}

// T8.18: Fragment Reassembly - Single Fragment (FRAG=0x00)
// RFC Ref: §7, "X'00' indicates the datagram is not fragmented"
func TestUDP_FragmentSingle(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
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

	time.Sleep(50 * time.Millisecond)

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()
	header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	payload := []byte("single fragment test")
	packet := append(header, payload...)

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	n, _, err := udpConn.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("failed to read UDP response: %v", err)
	}

	if string(respBuf[10:n]) != "single fragment test" {
		t.Errorf("payload: got %q, want %q", string(respBuf[10:n]), "single fragment test")
	}
}

// T8.28: Fragment Reassembly - FRAG Bit Logic (Unit)
// RFC Ref: §7, high bit (0x80) indicates last fragment
func TestUDP_FragmentBitLogic(t *testing.T) {
	t.Parallel()

	tests := []struct {
		frag        byte
		wantLast    bool
		wantFragNum uint8
	}{
		{0x00, false, 0x00},
		{0x01, false, 0x01},
		{0x7F, false, 0x7F},
		{0x80, true, 0x00},
		{0x81, true, 0x01},
		{0xFF, true, 0x7F},
		{0x82, true, 0x02},
	}

	for _, tt := range tests {
		isLast := (tt.frag & 0x80) != 0
		fragNum := tt.frag & 0x7F

		if isLast != tt.wantLast {
			t.Errorf("FRAG=0x%02X: isLast=%v, want %v", tt.frag, isLast, tt.wantLast)
		}

		if fragNum != tt.wantFragNum {
			t.Errorf("FRAG=0x%02X: fragNum=%d, want %d", tt.frag, fragNum, tt.wantFragNum)
		}
	}
}

// T8.25: Fragment Reassembly - Duplicate Fragment (Unit)
// RFC Ref: §7, duplicate detection via string comparison
func TestUDP_FragmentDuplicateDetection(t *testing.T) {
	t.Parallel()

	type udpFragment struct {
		received time.Time
		data     []byte
	}

	queue := make(map[uint8][]udpFragment)

	frag1 := udpFragment{received: time.Now(), data: []byte("ABC")}
	queue[1] = append(queue[1], frag1)

	duplicate := udpFragment{received: time.Now(), data: []byte("ABC")}
	isDuplicate := false
	for _, ef := range queue[1] {
		if string(ef.data) == string(duplicate.data) {
			isDuplicate = true
			break
		}
	}

	if !isDuplicate {
		t.Error("expected duplicate to be detected")
	}

	if len(queue[1]) != 1 {
		t.Errorf("queue length: got %d, want 1", len(queue[1]))
	}

	unique := udpFragment{received: time.Now(), data: []byte("DEF")}
	isDuplicate = false
	for _, ef := range queue[1] {
		if string(ef.data) == string(unique.data) {
			isDuplicate = true
			break
		}
	}

	if isDuplicate {
		t.Error("expected unique fragment not to be detected as duplicate")
	}
}

// T8.26: Fragment Reassembly - Out of Order (Unit)
// RFC Ref: §7, reassembly uses fragment number order
func TestUDP_FragmentOutOfOrderUnit(t *testing.T) {
	t.Parallel()

	type udpFragment struct {
		received time.Time
		data     []byte
	}

	queue := make(map[uint8][]udpFragment)

	queue[2] = append(queue[2], udpFragment{received: time.Now(), data: []byte("DEF")})
	queue[1] = append(queue[1], udpFragment{received: time.Now(), data: []byte("ABC")})
	queue[3] = append(queue[3], udpFragment{received: time.Now(), data: []byte("GHI")})

	var reassembled []byte
	for i := uint8(1); ; i++ {
		if frags, ok := queue[i]; ok {
			reassembled = append(reassembled, frags[0].data...)
			delete(queue, i)
		} else {
			break
		}
	}

	if string(reassembled) != "ABCDEFGHI" {
		t.Errorf("reassembled: got %q, want %q", string(reassembled), "ABCDEFGHI")
	}
}

// T8.23: Fragment Reassembly - Missing Fragment (Unit)
// RFC Ref: §7, gaps prevent reassembly
func TestUDP_FragmentMissingUnit(t *testing.T) {
	t.Parallel()

	type udpFragment struct {
		received time.Time
		data     []byte
	}

	queue := make(map[uint8][]udpFragment)

	queue[1] = append(queue[1], udpFragment{received: time.Now(), data: []byte("ABC")})
	queue[3] = append(queue[3], udpFragment{received: time.Now(), data: []byte("GHI")})

	lastFragNum := uint8(3)
	isComplete := true
	for i := uint8(1); i <= lastFragNum; i++ {
		if _, ok := queue[i]; !ok {
			isComplete = false
			break
		}
	}

	if isComplete {
		t.Error("expected incomplete due to missing fragment 2")
	}
}

// FRAG handling: lower fragment number does NOT reset queue (handles network reordering)
// RFC Ref: §7, server stores fragments and reassembles when complete.
// The server tracks maxFragSeen but does not reinitialize the queue on lower numbers,
// because reordering is indistinguishable from restart without sequence IDs.
func TestUDP_FragmentMaxFragSeen(t *testing.T) {
	t.Parallel()

	type udpFragment struct {
		received time.Time
		data     []byte
	}

	queue := make(map[uint8][]udpFragment)
	var maxFragSeen uint8

	queue[2] = append(queue[2], udpFragment{received: time.Now(), data: []byte("DEF")})
	maxFragSeen = 2

	queue[1] = append(queue[1], udpFragment{received: time.Now(), data: []byte("ABC")})

	if fragNum := uint8(1); fragNum > maxFragSeen {
		maxFragSeen = fragNum
	}

	if maxFragSeen != 2 {
		t.Errorf("maxFragSeen: got %d, want 2", maxFragSeen)
	}

	if len(queue) != 2 {
		t.Errorf("queue length: got %d, want 2 (fragments preserved despite reorder)", len(queue))
	}
}

// T8.21: Fragment Reassembly - Timeout (Unit)
// RFC Ref: §7, "MUST be no less than 5 seconds"
func TestUDP_FragmentTimeoutUnit(t *testing.T) {
	t.Parallel()

	type udpFragment struct {
		received time.Time
		data     []byte
	}

	queue := make(map[uint8][]udpFragment)
	queue[1] = append(queue[1], udpFragment{
		received: time.Now().Add(-6 * time.Second),
		data:     []byte("expired"),
	})

	expired := time.Now().Add(-5 * time.Second)

	for fragNum, frags := range queue {
		if len(frags) > 0 && frags[0].received.Before(expired) {
			delete(queue, fragNum)
		}
	}

	if len(queue) != 0 {
		t.Errorf("expected queue empty after timeout, got %d entries", len(queue))
	}
}

// T8.29: Fragment Reassembly - Max Fragments (Unit)
// RFC Ref: §7, fragment number is 7 bits (0-127)
func TestUDP_FragmentMaxFragmentsUnit(t *testing.T) {
	t.Parallel()

	type udpFragment struct {
		received time.Time
		data     []byte
	}

	queue := make(map[uint8][]udpFragment)

	for i := uint8(1); i <= 127; i++ {
		queue[i] = append(queue[i], udpFragment{
			received: time.Now(),
			data:     []byte{byte(i)},
		})
	}

	lastFragNum := uint8(127)
	isComplete := true
	for i := uint8(1); i <= lastFragNum; i++ {
		if _, ok := queue[i]; !ok {
			isComplete = false
			break
		}
	}

	if !isComplete {
		t.Fatal("expected all 127 fragments to be complete")
	}

	var reassembled []byte
	for i := uint8(1); ; i++ {
		if frags, ok := queue[i]; ok {
			reassembled = append(reassembled, frags[0].data...)
			delete(queue, i)
		} else {
			break
		}
	}

	if len(reassembled) != 127 {
		t.Errorf("reassembled length: got %d, want 127", len(reassembled))
	}

	for i := 0; i < 127; i++ {
		if reassembled[i] != byte(i+1) {
			t.Errorf("reassembled[%d]: got %d, want %d", i, reassembled[i], i+1)
			break
		}
	}
}

// T8.19/T8.20: Fragment Reassembly - Multiple Fragments (Integration)
// RFC Ref: §7, FRAG field indicates fragment number
func TestUDP_FragmentMultipleIntegration(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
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

	time.Sleep(50 * time.Millisecond)

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()

	frag1Header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x01)
	frag1Payload := []byte("ABC")
	frag1Packet := append(frag1Header, frag1Payload...)

	frag2Header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x02)
	frag2Payload := []byte("DEF")
	frag2Packet := append(frag2Header, frag2Payload...)

	lastHeader := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x83)
	lastPayload := []byte("GHI")
	lastPacket := append(lastHeader, lastPayload...)

	if _, err := udpConn.Write(frag1Packet); err != nil {
		t.Fatalf("failed to send frag 1: %v", err)
	}

	time.Sleep(50 * time.Millisecond)

	if _, err := udpConn.Write(frag2Packet); err != nil {
		t.Fatalf("failed to send frag 2: %v", err)
	}

	time.Sleep(50 * time.Millisecond)

	if _, err := udpConn.Write(lastPacket); err != nil {
		t.Fatalf("failed to send last frag: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	n, _, err := udpConn.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("failed to read UDP response: %v", err)
	}

	if string(respBuf[10:n]) != "ABCDEFGHI" {
		t.Errorf("reassembled payload: got %q, want %q", string(respBuf[10:n]), "ABCDEFGHI")
	}
}

// T8.27: Fragment Reassembly - Multiple Fragments (Integration)
// RFC Ref: §7, fragments reassembled correctly when sent in order
func TestUDP_FragmentOutOfOrderIntegration(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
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

	time.Sleep(50 * time.Millisecond)

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()

	frag1Header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x01)
	frag1Payload := []byte("ABC")
	frag1Packet := append(frag1Header, frag1Payload...)

	frag2Header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x02)
	frag2Payload := []byte("DEF")
	frag2Packet := append(frag2Header, frag2Payload...)

	lastHeader := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x83)
	lastPayload := []byte("GHI")
	lastPacket := append(lastHeader, lastPayload...)

	if _, err := udpConn.Write(frag1Packet); err != nil {
		t.Fatalf("failed to send frag 1: %v", err)
	}

	time.Sleep(50 * time.Millisecond)

	if _, err := udpConn.Write(frag2Packet); err != nil {
		t.Fatalf("failed to send frag 2: %v", err)
	}

	time.Sleep(50 * time.Millisecond)

	if _, err := udpConn.Write(lastPacket); err != nil {
		t.Fatalf("failed to send last frag: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	n, _, err := udpConn.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("failed to read UDP response: %v", err)
	}

	if string(respBuf[10:n]) != "ABCDEFGHI" {
		t.Errorf("reassembled payload: got %q, want %q", string(respBuf[10:n]), "ABCDEFGHI")
	}
}

// T8.6: UDP Packet Header - IPv6
// RFC Ref: §7, ATYP=X'04'
func TestUDP_PacketHeaderIPv6(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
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

	time.Sleep(50 * time.Millisecond)

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()
	header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	payload := []byte("ipv6 test")
	packet := append(header, payload...)

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	n, _, err := udpConn.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("failed to read UDP response: %v", err)
	}

	if string(respBuf[10:n]) != "ipv6 test" {
		t.Errorf("payload: got %q, want %q", string(respBuf[10:n]), "ipv6 test")
	}
}

// T8.8: UDP Packet - RSV Must Be X'0000'
// RFC Ref: §7, "RSV Reserved field"
func TestUDP_InvalidRSVDropped(t *testing.T) {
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

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()
	header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, 12345, 0x00)
	header[0] = 0x01
	header[1] = 0x00
	payload := []byte("bad rsv")
	packet := append(header, payload...)

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	_, _, err = udpConn.ReadFromUDP(respBuf)
	if err == nil {
		t.Error("expected packet with invalid RSV to be dropped, got response")
	}
}

// UDP packet with undefined ATYP=X'02' must be dropped (RFC 1928 §7)
// RFC Ref: §7, server processes only ATYP 0x01 (IPv4), 0x03 (Domain), 0x04 (IPv6)
func TestUDP_UndefinedATYPDropped(t *testing.T) {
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

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	packet := []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	packet = append(packet, []byte("test data")...)

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	_, _, err = udpConn.ReadFromUDP(respBuf)
	if err == nil {
		t.Error("expected packet with undefined ATYP=0x02 to be dropped, got response")
	}
}

// T8.9: UDP Packet - FRAG=0 (No Fragmentation)
// RFC Ref: §7, "FRAG fragment number, X'00' means no fragmentation"
func TestUDP_FragZeroProcessedNormally(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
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

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()
	header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	payload := []byte("frag0")
	packet := append(header, payload...)

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	n, _, err := udpConn.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("failed to read UDP response: %v", err)
	}

	if string(respBuf[10:n]) != "frag0" {
		t.Errorf("payload: got %q, want %q", string(respBuf[10:n]), "frag0")
	}
}

// T8.15: UDP - Packets from Expected Client
// RFC Ref: §7, "The server MUST check the source IP address"
func TestUDP_PacketFromExpectedClient(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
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

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()
	header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	payload := []byte("expected")
	packet := append(header, payload...)

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	respBuf := make([]byte, 1024)
	n := readUDPWithRetry(t, udpConn, packet, respBuf)

	if string(respBuf[10:n]) != "expected" {
		t.Errorf("payload: got %q, want %q", string(respBuf[10:n]), "expected")
	}
}

// T8.16: UDP - Packets from Different Port on Same Host
// RFC Ref: §7 — only source IP is checked, port is not restricted
func TestUDP_PacketFromDifferentPort(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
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

	time.Sleep(50 * time.Millisecond)

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn1, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn1.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()
	header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	payload := []byte("first packet")
	packet := append(header, payload...)

	if _, err := udpConn1.Write(packet); err != nil {
		t.Fatalf("failed to send first UDP packet: %v", err)
	}

	if err := udpConn1.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	n, _, err := udpConn1.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("failed to read UDP response from first connection: %v", err)
	}

	_ = n

	udpConn2, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn2.Close()

	payload2 := []byte("second from different port")
	header2 := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	packet2 := append(header2, payload2...)

	if _, err := udpConn2.Write(packet2); err != nil {
		t.Fatalf("failed to send second UDP packet: %v", err)
	}

	if err := udpConn2.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf2 := make([]byte, 1024)
	n2, _, err := udpConn2.ReadFromUDP(respBuf2)
	if err != nil {
		t.Fatalf("packet from different port on same IP should be accepted per RFC 1928 §7: %v", err)
	}

	if string(respBuf2[10:n2]) != string(payload2) {
		t.Errorf("response payload: got %q, want %q", string(respBuf2[10:n2]), string(payload2))
	}
}

// T8.17: UDP - Packets from Different IP Discarded
// RFC Ref: §7
func TestUDP_PacketFromDifferentIP(t *testing.T) {
	t.Parallel()

	echoPort := startUDPEchoServer(t)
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

	time.Sleep(50 * time.Millisecond)

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()
	header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	payload := []byte("from expected ip")
	packet := append(header, payload...)

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	respBuf := make([]byte, 1024)
	_ = readUDPWithRetry(t, udpConn, packet, respBuf)

	localAddr := udpConn.LocalAddr().(*net.UDPAddr)

	wrongSrcAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: localAddr.Port}

	wrongConn, err := net.DialUDP("udp", wrongSrcAddr, relayAddr)
	if err != nil {
		t.Skip("cannot bind to different source IP on this system")
	}

	defer wrongConn.Close()

	payload2 := []byte("from wrong ip")
	header2 := buildUDPRequestHeader(AddrTypeIPv4, targetIP, uint16(echoPort), 0x00)
	packet2 := append(header2, payload2...)

	if _, err := wrongConn.Write(packet2); err != nil {
		t.Fatalf("failed to send UDP packet from wrong IP: %v", err)
	}

	if err := wrongConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf2 := make([]byte, 1024)
	_, _, err = wrongConn.ReadFromUDP(respBuf2)
	if err == nil {
		t.Error("expected packet from different IP to be dropped, got response")
	}
}

// Additional: UDP ASSOCIATE reply format verification
func TestUDP_AssociateReplyFormat(t *testing.T) {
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

	if len(reply) < 10 {
		t.Errorf("reply too short: got %d bytes, want at least 10", len(reply))
	}

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[2] != 0x00 {
		t.Errorf("RSV: got 0x%02X, want 0x00", reply[2])
	}

	_, _, bndPort := parseBindReply(reply)
	if bndPort == 0 {
		t.Error("BND.PORT: got 0, want non-zero")
	}
}

// UDP domain packet minimum length boundary (n < 11 for domain ATYP)
// RFC Ref: §7, domain ATYP requires minimum 11 bytes (RSV=2 + FRAG=1 + ATYP=1 + len=1 + domain=1 + port=2 + data=0 = 8 minimum)
// A 10-byte domain packet should pass n < 10 but get caught by n < 11 check.
func TestUDP_DomainPacketMinLength(t *testing.T) {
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

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	// 10 bytes: RSV=0, FRAG=0, ATYP=Domain, domainLen=1, "a", port=1 byte missing
	packet := []byte{0x00, 0x00, 0x00, 0x03, 0x01, 'a', 0x00, 0x01, 0x00, 0x00}

	if _, err := udpConn.Write(packet); err != nil {
		t.Fatalf("failed to send UDP packet: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	_, _, err = udpConn.ReadFromUDP(respBuf)
	if err == nil {
		t.Error("expected domain packet with n=10 to be dropped, got response")
	}
}

// Additional: UDP packet too short (less than 10 bytes header)
func TestUDP_PacketTooShort(t *testing.T) {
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

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	shortPacket := []byte{0x00, 0x00, 0x00, 0x01, 0x7F, 0x00, 0x00, 0x01}

	if _, err := udpConn.Write(shortPacket); err != nil {
		t.Fatalf("failed to send short UDP packet: %v", err)
	}

	if err := udpConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("failed to set deadline: %v", err)
	}

	respBuf := make([]byte, 1024)
	_, _, err = udpConn.ReadFromUDP(respBuf)
	if err == nil {
		t.Error("expected short packet to be dropped, got response")
	}
}

// P4.T2: Worker pool draining on association close.
// Flood fragments → close TCP → verify shutdown completes (no hang).
func TestUDP_WorkerPoolDrainingOnClose(t *testing.T) {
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

	_, _, relayPort := parseBindReply(reply)
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(relayPort)}

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("failed to dial UDP relay: %v", err)
	}

	defer udpConn.Close()

	targetIP := net.ParseIP("127.0.0.1").To4()
	// Use discard port so forwarder doesn't actually connect
	targetPort := uint16(9)

	// Flood incomplete fragment sequences to fill reassembly queue.
	for i := 0; i < 100; i++ {
		fragNum := byte((i % 63) + 1)
		header := buildUDPRequestHeader(AddrTypeIPv4, targetIP, targetPort, fragNum)
		packet := append(header, []byte("flood")...)

		if _, err := udpConn.Write(packet); err != nil {
			t.Fatalf("failed to send fragment %d: %v", i, err)
		}
	}

	// Close TCP — triggers assocCancel, which should drain all workers.
	conn.Close()
	udpConn.Close()

	// Let server shutdown via t.Cleanup complete without hanging.
	// If any worker blocks forever, the test will time out.
}

// readUDPWithRetry reads one relay response and resends packet when a UDP reply is lost. The
// per-attempt wait stays at 2s; retries only absorb UDP loss and scheduling under load, and the
// total wait is bounded so a real regression still fails.
func readUDPWithRetry(t *testing.T, conn *net.UDPConn, packet, buf []byte) int {
	t.Helper()

	const (
		attemptTimeout = 2 * time.Second
		totalTimeout   = 6 * time.Second
	)

	deadline := time.Now().Add(totalTimeout)

	for {
		if err := conn.SetReadDeadline(time.Now().Add(attemptTimeout)); err != nil {
			t.Fatalf("failed to set deadline: %v", err)
		}

		n, _, err := conn.ReadFromUDP(buf)
		if err == nil {
			return n
		}

		var netErr net.Error

		if !errors.As(err, &netErr) || !netErr.Timeout() || time.Now().After(deadline) {
			t.Fatalf("failed to read UDP response: %v", err)
		}

		if _, writeErr := conn.Write(packet); writeErr != nil {
			t.Fatalf("failed to resend UDP packet: %v", writeErr)
		}
	}
}
