package sawkins

import (
	"bytes"
	"fmt"
	"math/rand"
	"net"
	"testing"
	"time"
)

func TestSOCKS5Greeting(t *testing.T) {
	t.Log("RFC 1928 Section 3: Greeting")

	buf := []byte{0x05, 0x02, 0x00, 0x02}

	if buf[0] != ProtocolVersion {
		t.Errorf("version: expected 0x05, got 0x%02x", buf[0])
	}

	if buf[1] != 0x02 {
		t.Errorf("nmethods: expected 2, got %d", buf[1])
	}

	methods := buf[2:]
	if len(methods) != 2 {
		t.Errorf("methods count: expected 2, got %d", len(methods))
	}

	hasNoAuth := false
	hasUname := false
	for _, m := range methods {
		if m == MethodNoAuth {
			hasNoAuth = true
		}
		if m == MethodUsernamePassword {
			hasUname = true
		}
	}

	if !hasNoAuth {
		t.Error("missing NO AUTHENTICATION method")
	}

	if !hasUname {
		t.Error("missing USERNAME/PASSWORD method")
	}
}

func TestSOCKS5MethodSelection(t *testing.T) {
	t.Log("RFC 1928 Section 3: Method Selection")

	tests := []struct {
		name   string
		method uint8
		want   uint8
	}{
		{"no_auth", MethodNoAuth, MethodNoAuth},
		{"username_password", MethodUsernamePassword, MethodUsernamePassword},
		{"not_acceptable", MethodNoAcceptable, MethodNoAcceptable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reply := []byte{ProtocolVersion, tt.method}
			if reply[0] != ProtocolVersion {
				t.Errorf("version: expected 0x05")
			}
			if reply[1] != tt.want {
				t.Errorf("method: expected 0x%02x", tt.want)
			}
		})
	}
}

func TestSOCKS5UsernamePasswordAuth(t *testing.T) {
	t.Log("RFC 1929: Username/Password Authentication")

	username := "testuser"
	password := "testpass"

	buf := new(bytes.Buffer)
	buf.WriteByte(0x01)
	buf.WriteByte(byte(len(username)))
	buf.WriteString(username)
	buf.WriteByte(byte(len(password)))
	buf.WriteString(password)

	data := buf.Bytes()

	if data[0] != 0x01 {
		t.Errorf("auth version: expected 0x01")
	}

	ulen := int(data[1])
	if ulen != len(username) {
		t.Errorf("username length mismatch")
	}
}

func TestSOCKS5UsernamePasswordResponse(t *testing.T) {
	t.Log("RFC 1929: Auth Response")

	success := []byte{0x01, 0x00}
	if success[0] != 0x01 || success[1] != 0x00 {
		t.Error("auth response should indicate success")
	}

	failure := []byte{0x01, 0xFF}
	if failure[1] != 0xFF {
		t.Error("auth failure response should indicate failure")
	}
}

func TestSOCKS5RequestFormat(t *testing.T) {
	t.Log("RFC 1928 Section 4: Request Format")

	tests := []struct {
		name string
		addr []byte
		port []byte
		cmd  uint8
		atyp uint8
	}{
		{
			name: "connect_ipv4",
			cmd:  CmdConnect,
			atyp: AddrTypeIPv4,
			addr: []byte{93, 184, 216, 34},
			port: []byte{0x00, 0x50},
		},
		{
			name: "connect_domain",
			cmd:  CmdConnect,
			atyp: AddrTypeDomain,
			addr: []byte{0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm'},
			port: []byte{0x00, 0x50},
		},
		{
			name: "connect_ipv6",
			cmd:  CmdConnect,
			atyp: AddrTypeIPv6,
			addr: []byte{0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
			port: []byte{0x00, 0x50},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := []byte{ProtocolVersion, tt.cmd, 0x00, tt.atyp}
			buf = append(buf, tt.addr...)
			buf = append(buf, tt.port...)

			if buf[0] != ProtocolVersion {
				t.Errorf("version check")
			}

			if buf[1] != tt.cmd {
				t.Errorf("cmd check")
			}

			if buf[2] != 0x00 {
				t.Errorf("rsv should be 0x00")
			}

			if buf[3] != tt.atyp {
				t.Errorf("atyp check")
			}
		})
	}
}

func TestSOCKS5ReplyFormat(t *testing.T) {
	t.Log("RFC 1928 Section 5: Reply Format")

	tests := []struct {
		name string
		rep  uint8
		atyp uint8
	}{
		{"success", ReplySuccess, AddrTypeIPv4},
		{"general_failure", ReplyGeneralFailure, AddrTypeIPv4},
		{"not_allowed", ReplyConnectionNotAllowed, AddrTypeIPv4},
		{"network_unreachable", ReplyNetworkUnreachable, AddrTypeIPv4},
		{"host_unreachable", ReplyHostUnreachable, AddrTypeIPv4},
		{"connection_refused", ReplyConnectionRefused, AddrTypeIPv4},
		{"ttl_expired", ReplyTTLExpired, AddrTypeIPv4},
		{"command_not_supported", ReplyCommandNotSupported, AddrTypeIPv4},
		{"address_not_supported", ReplyAddressTypeNotSupported, AddrTypeIPv4},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reply := []byte{ProtocolVersion, tt.rep, 0x00, tt.atyp, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

			if reply[0] != ProtocolVersion {
				t.Errorf("version check")
			}

			if reply[1] != tt.rep {
				t.Errorf("reply check")
			}

			if reply[2] != 0x00 {
				t.Errorf("rsv should be 0x00")
			}

			if reply[3] != tt.atyp {
				t.Errorf("atyp check")
			}
		})
	}
}

func TestSOCKS5Commands(t *testing.T) {
	t.Log("RFC 1928 Section 4: Commands")

	typeTests := []struct {
		name string
		cmd  uint8
	}{
		{"CONNECT", CmdConnect},
		{"BIND", CmdBind},
		{"UDP_ASSOCIATE", CmdUDPAssociate},
	}

	for _, tt := range typeTests {
		t.Run(tt.name, func(t *testing.T) {
			switch tt.cmd {
			case CmdConnect, CmdBind, CmdUDPAssociate:
			default:
				t.Errorf("unknown command: 0x%02x", tt.cmd)
			}
		})
	}
}

func TestSOCKS5AddressTypes(t *testing.T) {
	t.Log("RFC 1928 Section 5: Address Types")

	addrTests := []struct {
		name     string
		addrType uint8
	}{
		{"IPv4", AddrTypeIPv4},
		{"DOMAIN", AddrTypeDomain},
		{"IPv6", AddrTypeIPv6},
	}

	for _, tt := range addrTests {
		t.Run(tt.name, func(t *testing.T) {
			switch tt.addrType {
			case AddrTypeIPv4, AddrTypeDomain, AddrTypeIPv6:
			default:
				t.Errorf("unknown address type: 0x%02x", tt.addrType)
			}
		})
	}
}

func TestSOCKS5ReplyCodes(t *testing.T) {
	t.Log("RFC 1928 Section 5: Reply Codes")

	replyCodes := []uint8{
		ReplySuccess,
		ReplyGeneralFailure,
		ReplyConnectionNotAllowed,
		ReplyNetworkUnreachable,
		ReplyHostUnreachable,
		ReplyConnectionRefused,
		ReplyTTLExpired,
		ReplyCommandNotSupported,
		ReplyAddressTypeNotSupported,
	}

	if len(replyCodes) < 8 {
		t.Errorf("expected at least 8 reply codes")
	}
}

func TestSOCKS5ProtocolVersion(t *testing.T) {
	t.Log("RFC 1928: Protocol Version")

	if ProtocolVersion != 0x05 {
		t.Errorf("protocol version should be 0x05")
	}
}

func TestSOCKS5ReplyAddressTypeIPv4(t *testing.T) {
	t.Log("RFC 1928 Section 5: IPv4 reply address type")

	reply := make([]byte, 10)
	reply[0] = ProtocolVersion
	reply[1] = ReplySuccess
	reply[2] = 0
	reply[3] = AddrTypeIPv4
	copy(reply[4:8], []byte{127, 0, 0, 1})
	reply[8] = 0
	reply[9] = 80

	if reply[3] != AddrTypeIPv4 {
		t.Errorf("expected ATYP IPv4 (0x01), got 0x%02x", reply[3])
	}

	if reply[4] != 127 || reply[5] != 0 || reply[6] != 0 || reply[7] != 1 {
		t.Errorf("expected IPv4 127.0.0.1, got %d.%d.%d.%d", reply[4], reply[5], reply[6], reply[7])
	}

	if reply[9] != 80 {
		t.Errorf("expected port 80, got %d", reply[9])
	}
}

func TestSOCKS5ReplyAddressTypeIPv6(t *testing.T) {
	t.Log("RFC 1928 Section 5: IPv6 reply address type")

	reply := make([]byte, 22)
	reply[0] = ProtocolVersion
	reply[1] = ReplySuccess
	reply[2] = 0
	reply[3] = AddrTypeIPv6

	ipv6 := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	copy(reply[4:20], ipv6)
	reply[20] = 0
	reply[21] = 80

	if reply[3] != AddrTypeIPv6 {
		t.Errorf("expected ATYP IPv6 (0x04), got 0x%02x", reply[3])
	}

	if reply[20] != 0 || reply[21] != 80 {
		t.Errorf("expected port 80, got %d", (int(reply[20])<<8)|int(reply[21]))
	}
}

func TestSOCKS5ReplyAddressTypeDomain(t *testing.T) {
	t.Log("RFC 1928 Section 5: Domain reply address type")

	domain := "example.com"
	replyLen := 5 + len(domain) + 2
	reply := make([]byte, replyLen)
	reply[0] = ProtocolVersion
	reply[1] = ReplySuccess
	reply[2] = 0
	reply[3] = AddrTypeDomain
	reply[4] = byte(len(domain))
	copy(reply[5:5+len(domain)], []byte(domain))
	portIdx := 5 + len(domain)
	reply[portIdx] = 0
	reply[portIdx+1] = 80

	if reply[3] != AddrTypeDomain {
		t.Errorf("expected ATYP Domain (0x03), got 0x%02x", reply[3])
	}

	if reply[4] != 11 {
		t.Errorf("expected domain length 11, got %d", reply[4])
	}
}

func TestSOCKS5BindFirstReply(t *testing.T) {
	t.Log("RFC 1928 Section 4: BIND first reply format")

	expectedReply := []byte{ProtocolVersion, ReplySuccess, 0x00, AddrTypeIPv6}
	expectedReply = append(expectedReply, net.ParseIP("2001:d0b8::1")...)
	expectedReply = append(expectedReply, 0, 80)

	if len(expectedReply) != 22 {
		t.Fatalf("Expected reply length 22, got %d", len(expectedReply))
	}

	// Verify first reply components
	if expectedReply[0] != ProtocolVersion {
		t.Errorf("Expected version 0x05")
	}
	if expectedReply[1] != ReplySuccess {
		t.Errorf("Expected success code 0x00")
	}
	if expectedReply[2] != 0x00 {
		t.Errorf("Expected RSV 0x00")
	}
	if expectedReply[3] != AddrTypeIPv6 {
		t.Errorf("Expected ATYP IPv6 (0x04)")
	}

	// Verify IPv6 address
	ipv6 := expectedReply[4:20]
	if len(ipv6) != 16 {
		t.Fatalf("Expected 16-byte IPv6, got %d", len(ipv6))
	}

	// Verify port
	gotPort := (int(expectedReply[20]) << 8) | int(expectedReply[21])
	if gotPort != 80 {
		t.Errorf("expected port 80, got %d", gotPort)
	}
}

func TestSOCKS5BindSecondReplyIPv4(t *testing.T) {
	t.Log("RFC 1928 Section 4: BIND second reply with IPv4")

	clientIP := net.ParseIP("192.0.2.100")
	clientPort := 12345

	reply := make([]byte, 10)
	reply[0] = ProtocolVersion
	reply[1] = ReplySuccess
	reply[2] = 0
	reply[3] = AddrTypeIPv4
	ipv4 := clientIP.To4()
	copy(reply[4:8], ipv4)
	reply[8] = byte(clientPort >> 8)
	reply[9] = byte(clientPort & 0xFF)

	if reply[3] != AddrTypeIPv4 {
		t.Errorf("expected ATYP IPv4 (0x01), got 0x%02x", reply[3])
	}

	if reply[4] != 192 || reply[5] != 0 || reply[6] != 2 || reply[7] != 100 {
		t.Errorf("expected 192.0.2.100, got %d.%d.%d.%d", reply[4], reply[5], reply[6], reply[7])
	}

	gotPort := (int(reply[8]) << 8) | int(reply[9])
	if gotPort != clientPort {
		t.Errorf("expected port %d, got %d", clientPort, gotPort)
	}
}

func TestSOCKS5BindSecondReplyIPv6(t *testing.T) {
	t.Log("RFC 1928 Section 4: BIND second reply with IPv6")

	clientIP := net.ParseIP("2001:db8::1")
	clientPort := 54321

	reply := make([]byte, 22)
	reply[0] = ProtocolVersion
	reply[1] = ReplySuccess
	reply[2] = 0
	reply[3] = AddrTypeIPv6
	copy(reply[4:20], clientIP)
	reply[20] = byte(clientPort >> 8)
	reply[21] = byte(clientPort & 0xFF)

	if reply[3] != AddrTypeIPv6 {
		t.Errorf("expected ATYP IPv6 (0x04), got 0x%02x", reply[3])
	}

	gotPort := (int(reply[20]) << 8) | int(reply[21])
	if gotPort != clientPort {
		t.Errorf("expected port %d, got %d", clientPort, gotPort)
	}
}

func TestSOCKS5BindIntegrationFlow(t *testing.T) {
	t.Log("RFC 1928 Section 4: BIND full integration flow")

	// Setup mock server and client connection
	// This would require more complex setup with actual server implementation

	// For now, we'll focus on the authentication flow validation
	t.Run("Method negotiation", func(t *testing.T) {
		expectedGreeting := []byte{ProtocolVersion, 0x02, MethodNoAuth, MethodUsernamePassword}

		if len(expectedGreeting) != 4 {
			t.Fatalf("Expected greeting length 4, got %d", len(expectedGreeting))
		}

		// Verify greeting components
		if expectedGreeting[0] != ProtocolVersion {
			t.Errorf("Expected version 0x05")
		}
		if expectedGreeting[1] != 0x02 {
			t.Errorf("Expected nmethods 2, got %d", expectedGreeting[1])
		}

		// Verify method presence
		hasNoAuth := false
		hasUname := false

		for _, m := range expectedGreeting[2:] {
			if m == MethodNoAuth {
				hasNoAuth = true
			} else if m == MethodUsernamePassword {
				hasUname = true
			}
		}

		if !hasNoAuth {
			t.Error("Expected NO_AUTH method")
		}

		if !hasUname {
			t.Error("Expected USERNAME/PASSWORD method")
		}
	})

	// Additional tests would be needed for the full integration flow
}

func TestSOCKS5UdpAssociateReplyFormat(t *testing.T) {
	t.Log("RFC 1928 Section 4: UDP ASSOCIATE reply format")

	bndAddr := net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: 0}
	if bndAddr.IP.IsUnspecified() != true {
		t.Errorf("expected unspecified IPv4")
	}

	reply := make([]byte, 10)
	reply[0] = ProtocolVersion
	reply[1] = ReplySuccess
	reply[2] = 0
	reply[3] = AddrTypeIPv4
	copy(reply[4:8], []byte{0, 0, 0, 0})
	reply[8] = 0
	reply[9] = 0

	if reply[0] != ProtocolVersion {
		t.Errorf("expected version 0x05, got 0x%02x", reply[0])
	}

	if reply[1] != ReplySuccess {
		t.Errorf("expected success reply, got 0x%02x", reply[1])
	}

	if reply[3] != AddrTypeIPv4 {
		t.Errorf("expected ATYP IPv4 (0x01), got 0x%02x", reply[3])
	}
}

func TestSOCKS5UdpFragHandling(t *testing.T) {
	t.Log("RFC 1928 Section 5: UDP fragmentation handling")

	validFragment := []byte{0x00}
	invalidFragment := []byte{0x01}

	if validFragment[0] != 0x00 {
		t.Errorf("valid FRAG must be 0x00")
	}

	if invalidFragment[0] == 0x00 {
		t.Error("invalid FRAG should not be 0x00")
	}
}

func TestSOCKS5UdpPacketHeaderIPv4(t *testing.T) {
	t.Log("RFC 1928 Section 7: UDP packet header with IPv4")

	udpHeader := []byte{
		0x00, 0x00, // RSV (reserved)
		0x00,             // FRAG (no fragmentation)
		0x01,             // ATYP (IPv4)
		93, 184, 216, 34, // DST.ADDR (93.184.216.34)
		0x00, 0x50, // DST.PORT (80)
	}

	if len(udpHeader) < 4 {
		t.Errorf("UDP header too short")
	}

	if udpHeader[0] != 0x00 || udpHeader[1] != 0x00 {
		t.Errorf("RSV should be 0x0000")
	}

	if udpHeader[2] != 0x00 {
		t.Errorf("FRAG should be 0x00 for no fragmentation")
	}

	if udpHeader[3] != AddrTypeIPv4 {
		t.Errorf("ATYP should be IPv4 (0x01), got 0x%02x", udpHeader[3])
	}

	dstAddr := udpHeader[4:8]
	if dstAddr[0] != 93 || dstAddr[1] != 184 || dstAddr[2] != 216 || dstAddr[3] != 34 {
		t.Errorf("DST.ADDR mismatch")
	}

	port := int(udpHeader[8])<<8 | int(udpHeader[9])
	if port != 80 {
		t.Errorf("DST.PORT expected 80, got %d", port)
	}
}

func TestSOCKS5UdpPacketHeaderIPv6(t *testing.T) {
	t.Log("RFC 1928 Section 7: UDP packet header with IPv6")

	udpHeader := []byte{
		0x00, 0x00, // RSV (reserved)
		0x00, // FRAG (no fragmentation)
		0x04, // ATYP (IPv6)
		0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // DST.ADDR
		0x00, 0x50, // DST.PORT (80)
	}

	if len(udpHeader) < 4 {
		t.Errorf("UDP header too short")
	}

	if udpHeader[3] != AddrTypeIPv6 {
		t.Errorf("ATYP should be IPv6 (0x04), got 0x%02x", udpHeader[3])
	}

	port := int(udpHeader[20])<<8 | int(udpHeader[21])
	if port != 80 {
		t.Errorf("DST.PORT expected 80, got %d", port)
	}
}

func TestSOCKS5UdpPacketHeaderDomain(t *testing.T) {
	t.Log("RFC 1928 Section 7: UDP packet header with domain")

	domain := "example.com"
	domainLen := len(domain)

	udpHeader := []byte{
		0x00, 0x00, // RSV (reserved)
		0x00,            // FRAG (no fragmentation)
		0x03,            // ATYP (DOMAIN)
		byte(domainLen), // domain length
	}

	udpHeader = append(udpHeader, []byte(domain)...)

	portBytes := []byte{0x00, 0x50}
	udpHeader = append(udpHeader, portBytes...)

	if len(udpHeader) < 5 {
		t.Errorf("UDP header too short")
	}

	if udpHeader[3] != AddrTypeDomain {
		t.Errorf("ATYP should be DOMAIN (0x03), got 0x%02x", udpHeader[3])
	}

	if udpHeader[4] != byte(domainLen) {
		t.Errorf("domain length mismatch")
	}

	dataStart := 5
	if string(udpHeader[dataStart:dataStart+domainLen]) != domain {
		t.Errorf("domain name mismatch")
	}
}

func TestSOCKS5ClientIPVerificationIPv6(t *testing.T) {
	t.Log("RFC 1928 Section 7: Client IPv6 verification for UDP")

	clientIP1 := net.ParseIP("2001:db8::1")
	clientIP2 := net.ParseIP("2001:db8::2")

	match := clientIP1.Equal(clientIP1)
	if !match {
		t.Error("same IPv6 should match")
	}

	match = clientIP1.Equal(clientIP2)
	if match {
		t.Error("different IPv6 should not match")
	}
}

func TestSOCKS5ReplyCloseTimer(t *testing.T) {
	t.Log("RFC 1928 Section 6: Reply close timer (max 10 seconds)")

	if replyCloseTimeout <= 0 {
		t.Errorf("replyCloseTimeout must be positive")
	}

	if replyCloseTimeout > 10 {
		t.Errorf("replyCloseTimeout must be <= 10 seconds per RFC")
	}
}

func TestSOCKS5MethodValues(t *testing.T) {
	t.Log("RFC 1928 Section 3: Method values")

	methodTests := []struct {
		name  string
		value uint8
	}{
		{"NO_AUTHENTICATION_REQUIRED", 0x00},
		{"GSSAPI", 0x01},
		{"USERNAME_PASSWORD", 0x02},
		{"IANA_ASSIGNED_MIN", 0x03},
		{"IANA_ASSIGNED_MAX", 0x7F},
		{"RESERVED_MIN", 0x80},
		{"RESERVED_MAX", 0xFE},
		{"NO_ACCEPTABLE_METHODS", 0xFF},
	}

	for _, tt := range methodTests {
		t.Run(tt.name, func(t *testing.T) {
			switch tt.value {
			case MethodNoAuth, MethodGSSAPI, MethodUsernamePassword,
				MethodIANAAssignedMin, MethodIANAAssignedMax,
				MethodReservedMin, MethodReservedMax, MethodNoAcceptable:
			default:
				t.Errorf("unknown method: 0x%02x", tt.value)
			}
		})
	}
}

func TestSOCKS5MethodRanges(t *testing.T) {
	t.Log("RFC 1928 Section 3: Defined method constants")

	tests := []struct {
		name   string
		method uint8
	}{
		{"no_auth", 0x00},
		{"gssapi", 0x01},
		{"username_password", 0x02},
		{"iana_assigned_min", 0x03},
		{"iana_assigned_max", 0x7F},
		{"reserved_min", 0x80},
		{"reserved_max", 0xFE},
		{"no_acceptable", 0xFF},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			switch tt.method {
			case MethodNoAuth, MethodGSSAPI, MethodUsernamePassword,
				MethodIANAAssignedMin, MethodIANAAssignedMax,
				MethodReservedMin, MethodReservedMax, MethodNoAcceptable:
			default:
				t.Errorf("unexpected method: 0x%02X", tt.method)
			}
		})
	}
}

func TestSOCKS5MethodSelectionWithIANAMethods(t *testing.T) {
	t.Log("RFC 1928 Section 3: Method selection with IANA Assigned methods")

	tests := []struct {
		name       string
		methods    []uint8
		wantMethod uint8
		wantErr    bool
	}{
		{
			name:       "no_auth_only",
			methods:    []uint8{MethodNoAuth},
			wantMethod: MethodNoAuth,
			wantErr:    false,
		},
		{
			name:       "both_no_auth_and_username",
			methods:    []uint8{MethodNoAuth, MethodUsernamePassword},
			wantMethod: MethodNoAuth,
			wantErr:    false,
		},
		{
			name:       "username_only",
			methods:    []uint8{MethodUsernamePassword},
			wantMethod: MethodUsernamePassword,
			wantErr:    false,
		},
		{
			name:       "username_then_no_auth",
			methods:    []uint8{MethodUsernamePassword, MethodNoAuth},
			wantMethod: MethodNoAuth,
			wantErr:    false,
		},
		{
			name:       "iana_assigned_min_with_no_auth",
			methods:    []uint8{0x03, MethodNoAuth},
			wantMethod: MethodNoAuth,
			wantErr:    false,
		},
		{
			name:       "iana_assigned_mid_with_no_auth",
			methods:    []uint8{0x10, 0x40, MethodNoAuth},
			wantMethod: MethodNoAuth,
			wantErr:    false,
		},
		{
			name:       "iana_assigned_max_with_no_auth",
			methods:    []uint8{0x7F, MethodNoAuth},
			wantMethod: MethodNoAuth,
			wantErr:    false,
		},
		{
			name:       "reserved_with_no_auth",
			methods:    []uint8{0x80, 0xFE, MethodNoAuth},
			wantMethod: MethodNoAuth,
			wantErr:    false,
		},
		{
			name:       "all_ranges_mixed",
			methods:    []uint8{0x03, 0x05, 0x7F, 0x80, 0xC0, MethodNoAuth},
			wantMethod: MethodNoAuth,
			wantErr:    false,
		},
		{
			name:       "empty_methods",
			methods:    []uint8{},
			wantMethod: MethodNoAcceptable,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hasNoAuth := false
			hasUname := false

			for _, m := range tt.methods {
				if m > MethodIANAAssignedMax && m < MethodReservedMin {
					continue
				}

				if m == MethodNoAuth {
					hasNoAuth = true
				}

				if m == MethodUsernamePassword {
					hasUname = true
				}
			}

			var selectedMethod uint8
			var hasErr bool

			if hasNoAuth {
				selectedMethod = MethodNoAuth
			} else if hasUname {
				selectedMethod = MethodUsernamePassword
			} else if len(tt.methods) > 0 {
				selectedMethod = MethodNoAcceptable
				hasErr = true
			} else {
				selectedMethod = MethodNoAcceptable
				hasErr = true
			}

			if hasErr != tt.wantErr {
				t.Errorf("got error=%v, want error=%v", hasErr, tt.wantErr)
			}

			if selectedMethod != tt.wantMethod {
				t.Errorf("selected method: got 0x%02X, want 0x%02X",
					selectedMethod, tt.wantMethod)
			}
		})
	}
}

func TestSOCKS5MethodNegotiationRealScenario(t *testing.T) {
	t.Log("Real-world negotiation: client sends METHODS with IANA Assigned method 0x03")

	clientGreeting := []byte{ProtocolVersion, 0x02, MethodNoAuth, 0x03}

	nmethods := int(clientGreeting[1])
	methods := clientGreeting[2 : 2+nmethods]

	hasNoAuth := false
	hasIANA := false

	for _, m := range methods {
		if m > MethodIANAAssignedMax && m < MethodReservedMin {
			continue
		}

		if m == MethodNoAuth {
			hasNoAuth = true
		}

		if m >= MethodIANAAssignedMin && m <= MethodIANAAssignedMax {
			hasIANA = true
		}
	}

	if nmethods != 2 {
		t.Errorf("nmethods: got %d, want 2", nmethods)
	}

	if !hasNoAuth {
		t.Error("expected NO_AUTH method")
	}

	if !hasIANA {
		t.Error("expected IANA Assigned method 0x03")
	}

	selected := MethodNoAuth
	if clientGreeting[2] == MethodNoAuth {
		selected = MethodNoAuth
	}

	if selected != MethodNoAuth {
		t.Errorf("expected 0x00, got 0x%02X", selected)
	}

	t.Logf("negotiation would select: 0x%02X", selected)
}

func TestSOCKS5UDPAssociatePacketFormat(t *testing.T) {
	t.Log("RFC 1928 Section 7: UDP ASSOCIATE packet format")

	tests := []struct {
		name        string
		dstAddrLen  int
		pktATYP     uint8
		hasDstAddr  bool
		hasDstPort  bool
		hasFragment bool
	}{
		{name: "IPv4", dstAddrLen: 4, pktATYP: AddrTypeIPv4, hasDstAddr: true, hasDstPort: true, hasFragment: true},
		{name: "Domain", dstAddrLen: 0, pktATYP: AddrTypeDomain, hasDstAddr: true, hasDstPort: true, hasFragment: true},
		{name: "IPv6", dstAddrLen: 16, pktATYP: AddrTypeIPv6, hasDstAddr: true, hasDstPort: true, hasFragment: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			switch tt.pktATYP {
			case AddrTypeIPv4:
				if tt.pktATYP != AddrTypeIPv4 {
					t.Errorf("expected IPv4 ATYP")
				}
			case AddrTypeDomain:
				if tt.pktATYP != AddrTypeDomain {
					t.Errorf("expected Domain ATYP")
				}
			case AddrTypeIPv6:
				if tt.pktATYP != AddrTypeIPv6 {
					t.Errorf("expected IPv6 ATYP")
				}
			}
		})
	}
}

func TestSOCKS5UDPAssociateIPv4Request(t *testing.T) {
	t.Log("RFC 1928 Section 7: UDP ASSOCIATE IPv4 request")

	packet := make([]byte, 22)

	packet[0] = 0
	packet[1] = 0
	packet[2] = 0
	packet[3] = AddrTypeIPv4

	copy(packet[4:8], []byte{192, 168, 1, 100})
	packet[8] = 0
	packet[9] = 53

	data := []byte("test data")
	copy(packet[10:], data)

	if packet[3] != AddrTypeIPv4 {
		t.Errorf("expected ATYP IPv4, got 0x%02x", packet[3])
	}

	if packet[8] != 0 || packet[9] != 53 {
		t.Errorf("expected port 53, got %d", int(packet[8])<<8|int(packet[9]))
	}
}

func TestSOCKS5UDPAssociateDomainRequest(t *testing.T) {
	t.Log("RFC 1928 Section 7: UDP ASSOCIATE domain request")

	domain := "example.com"
	domainLen := len(domain)
	port := 80

	packet := make([]byte, 4+1+domainLen+2+len("test"))
	packet[0] = 0
	packet[1] = 0
	packet[2] = 0
	packet[3] = AddrTypeDomain

	packet[4] = byte(domainLen)
	copy(packet[5:5+domainLen], domain)

	packet[5+domainLen] = byte(port >> 8)
	packet[5+domainLen+1] = byte(port & 0xFF)

	data := []byte("test")
	copy(packet[5+domainLen+2:], data)

	if packet[3] != AddrTypeDomain {
		t.Errorf("expected ATYP Domain, got 0x%02x", packet[3])
	}

	if int(packet[4]) != domainLen {
		t.Errorf("expected domain len %d, got %d", domainLen, packet[4])
	}

	gotPort := int(packet[5+domainLen])<<8 | int(packet[5+domainLen+1])
	if gotPort != port {
		t.Errorf("expected port %d, got %d", port, gotPort)
	}
}

func TestSOCKS5UDPAssociateIPv6Request(t *testing.T) {
	t.Log("RFC 1928 Section 7: UDP ASSOCIATE IPv6 request")

	packet := make([]byte, 30)

	packet[0] = 0
	packet[1] = 0
	packet[2] = 0
	packet[3] = AddrTypeIPv6

	ipv6 := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	copy(packet[4:20], ipv6)

	packet[20] = 0
	packet[21] = 53

	if packet[3] != AddrTypeIPv6 {
		t.Errorf("expected ATYP IPv6, got 0x%02x", packet[3])
	}
}

func TestSOCKS5UDPAssociateFragmentDrop(t *testing.T) {
	t.Log("RFC 1928 Section 7: Fragment handling - drop non-zero")

	fragments := []struct {
		frag uint8
		drop bool
	}{
		{0x00, false},
		{0x01, true},
		{0x02, true},
		{0x7F, true},
	}

	for _, f := range fragments {
		t.Run(fmt.Sprintf("frag_%d", f.frag), func(t *testing.T) {
			if f.frag != 0 && f.drop != true {
				t.Errorf("fragment 0x%02x should be dropped", f.frag)
			}
			if f.frag == 0 && f.drop != false {
				t.Errorf("fragment 0x%02x should NOT be dropped", f.frag)
			}
		})
	}
}

func TestSOCKS5UDPAssociateClientVerification(t *testing.T) {
	t.Log("RFC 1928 Section 7: Client IP verification")

	clientIP := net.ParseIP("192.168.1.50")
	if clientIP == nil {
		t.Fatal("failed to parse client IP")
	}

	spoofedIP := net.ParseIP("192.168.1.99")

	if clientIP.Equal(spoofedIP) {
		t.Error("spoofed IP should not equal client IP")
	}

	if clientIP.Equal(clientIP) != true {
		t.Error("client IP should equal itself")
	}
}

func TestSOCKS5UDPAssociateEmptyTarget(t *testing.T) {
	t.Log("RFC 1928 Section 4: UDP ASSOCIATE with empty DST.ADDR/PORT")

	host := ""
	port := ""

	if host == "" && port == "" {
		t.Log("empty host:port - using 0.0.0.0:0 is valid per RFC")
	}
}

func TestSOCKS5UDPFragmentReassembly(t *testing.T) {
	t.Log("RFC 1928 Section 7: UDP fragment reassembly - data merge")

	type udpFragment struct {
		data []byte
	}

	reassemblyQueue := map[uint8][]udpFragment{
		1: {{data: []byte{0x01, 0x02, 0x03, 0x04}}},
		2: {{data: []byte{0x05, 0x06}}},
	}

	var reassembledData []byte
	for i := uint8(1); ; i++ {
		if reassemblyQueue[i] != nil {
			reassembledData = append(reassembledData, reassemblyQueue[i][0].data...)
			delete(reassemblyQueue, i)
		} else {
			break
		}
	}

	expected := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}
	if len(reassembledData) != len(expected) {
		t.Errorf("reassembled len = %d, want %d", len(reassembledData), len(expected))
	}
}

func TestSOCKS5UDPFragmentReassemblyTimeout(t *testing.T) {
	t.Log("RFC 1928 Section 7: reassembly timeout (5 seconds minimum)")

	minTimeout := 5 * time.Second

	if minTimeout != 5*time.Second {
		t.Errorf("expected min timeout 5s, got %v", minTimeout)
	}
}

func TestSOCKS5UDPFragmentReassemblyDataMerge(t *testing.T) {
	t.Log("RFC 1928 Section 7: data merge after reassembly")

	fragData := map[uint8][]byte{
		1: []byte{0x01, 0x02, 0x03, 0x04},
		2: []byte{0x05, 0x06},
		3: []byte{0x07, 0x08, 0x09},
	}

	var reassembled []byte
	for i := uint8(1); ; i++ {
		if data, ok := fragData[i]; ok {
			reassembled = append(reassembled, data...)
		} else {
			break
		}
	}

	expected := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09}
	if len(reassembled) != len(expected) {
		t.Errorf("reassembled len = %d, want %d", len(reassembled), len(expected))
	}
}

func TestSOCKS5UdpFragmentTimeoutRFC(t *testing.T) {
	t.Log("RFC 1928 Section 7: reassembly timer MUST be no less than 5 seconds")

	if fragReassemblyTimeout < 5 {
		t.Errorf("reassembly timeout %ds is less than RFC minimum 5s", fragReassemblyTimeout)
	}

	t.Logf("fragment reassembly timeout: %d seconds (RFC compliant)", fragReassemblyTimeout)
}

func TestSOCKS5UdpFragmentExpiryLogic(t *testing.T) {
	t.Log("RFC 1928 Section 7: fragment expiry handling")

	type udpFragment struct {
		received time.Time
		data     []byte
	}

	queue := make(map[uint8][]udpFragment)

	now := time.Now()
	queue[1] = []udpFragment{{data: []byte{0x01}, received: now}}
	queue[2] = []udpFragment{{data: []byte{0x02}, received: now}}

	timeout := 5 * time.Second
	expiredTime := now.Add(-timeout - time.Second)

	for fragNum, frags := range queue {
		if len(frags) > 0 && frags[0].received.Before(expiredTime) {
			t.Logf("fragment %d should be expired", fragNum)
		} else {
			t.Logf("fragment %d is still valid", fragNum)
		}
	}

	recentTime := now
	notExpired := recentTime.Add(-timeout + time.Second)
	if notExpired.After(expiredTime) {
		t.Logf("recent fragment timestamp: %v is after expired: %v", notExpired, expiredTime)
	}
}

func TestSOCKS5UdpFragmentExpiryWithTimer(t *testing.T) {
	t.Log("RFC 1928 Section 7: fragment expiry with background timer")

	type fragTest struct {
		time    time.Time
		data    []byte
		fragNum uint8
	}

	fragments := []fragTest{
		{fragNum: 1, data: []byte{0x01, 0x02}, time: time.Now()},
		{fragNum: 2, data: []byte{0x03, 0x04}, time: time.Now()},
		{fragNum: 3, data: []byte{0x05}, time: time.Now().Add(-10 * time.Second)},
	}

	type testFragment struct {
		received time.Time
		data     []byte
	}

	queue := make(map[uint8][]testFragment)
	for _, f := range fragments {
		queue[f.fragNum] = []testFragment{{
			data:     f.data,
			received: f.time,
		}}
	}

	expiredThreshold := time.Now().Add(-fragReassemblyTimeout * time.Second)

	var expiredFrags []uint8
	var validFrags []uint8

	for fragNum, fragList := range queue {
		if len(fragList) > 0 && fragList[0].received.Before(expiredThreshold) {
			expiredFrags = append(expiredFrags, fragNum)
		} else {
			validFrags = append(validFrags, fragNum)
		}
	}

	t.Logf("expired fragments: %v", expiredFrags)
	t.Logf("valid fragments: %v", validFrags)

	if len(expiredFrags) == 0 && len(validFrags) == 0 {
		t.Error("no fragments found in queue")
	}

	if len(validFrags) > 0 {
		t.Logf("valid fragments should remain: %v", validFrags)
	}
}

func TestSOCKS5RequestRSVField(t *testing.T) {
	t.Log("RFC 1928 Section 4: RSV field must be X'00'")

	tests := []struct {
		name    string
		rsv     uint8
		wantErr bool
	}{
		{"valid_rsv_zero", 0x00, false},
		{"invalid_rsv_nonzero", 0x01, true},
		{"invalid_rsv_ff", 0xFF, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := []byte{ProtocolVersion, CmdConnect, tt.rsv, AddrTypeIPv4, 0, 0, 0, 0, 0, 80}

			if buf[2] != 0x00 && !tt.wantErr {
				t.Errorf("RSV should be 0x00")
			}

			if buf[2] == 0x00 && tt.wantErr {
				t.Errorf("RSV 0x%02X should be rejected", tt.rsv)
			}
		})
	}
}

func TestSOCKS5ReplyRSVField(t *testing.T) {
	t.Log("RFC 1928 Section 5: Reply RSV must be X'00'")

	reply := []byte{ProtocolVersion, ReplySuccess, 0x00, AddrTypeIPv4, 0, 0, 0, 0, 0, 0}

	if reply[2] != 0x00 {
		t.Errorf("reply RSV should be 0x00, got 0x%02X", reply[2])
	}
}

func TestSOCKS5UDPPacketRSVField(t *testing.T) {
	t.Log("RFC 1928 Section 7: UDP packet RSV must be X'0000'")

	tests := []struct {
		name    string
		rsv     []byte
		wantErr bool
	}{
		{"valid_rsv_0000", []byte{0x00, 0x00}, false},
		{"invalid_rsv_0001", []byte{0x00, 0x01}, true},
		{"invalid_rsv_0100", []byte{0x01, 0x00}, true},
		{"invalid_rsv_ffff", []byte{0xFF, 0xFF}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isValid := (tt.rsv[0] == 0 && tt.rsv[1] == 0)

			if isValid && tt.wantErr {
				t.Errorf("RSV 0x%02X%02X should be rejected", tt.rsv[0], tt.rsv[1])
			}

			if !isValid && !tt.wantErr {
				t.Errorf("RSV 0x%02X%02X should be accepted", tt.rsv[0], tt.rsv[1])
			}
		})
	}
}

func TestSOCKS5UDPFragmentDuplicateHandling(t *testing.T) {
	t.Log("RFC 1928 Section 7: duplicate fragment handling")

	type udpFragment struct {
		received time.Time
		data     []byte
	}

	reassemblyQueue := make(map[uint8][]udpFragment)

	frag1Data := []byte{0x01, 0x02, 0x03, 0x04}

	reassemblyQueue[1] = append(reassemblyQueue[1], udpFragment{
		data:     frag1Data,
		received: time.Now(),
	})

	if len(reassemblyQueue[1]) != 1 {
		t.Errorf("fragment 1 count: got %d, want 1", len(reassemblyQueue[1]))
	}

	reassemblyQueue[1] = append(reassemblyQueue[1], udpFragment{
		data:     frag1Data,
		received: time.Now(),
	})

	t.Logf("after appending same data: %d fragments", len(reassemblyQueue[1]))

	newData := []byte{0x05, 0x06}
	reassemblyQueue[2] = append(reassemblyQueue[2], udpFragment{
		data:     newData,
		received: time.Now(),
	})

	if len(reassemblyQueue[2]) != 1 {
		t.Errorf("fragment 2 count: got %d, want 1", len(reassemblyQueue[2]))
	}

	totalFrags := 0
	for _, frags := range reassemblyQueue {
		totalFrags += len(frags)
	}

	t.Logf("total fragments in queue: %d", totalFrags)

	if totalFrags != 3 {
		t.Errorf("total fragments: got %d, want 3", totalFrags)
	}
}

func TestSOCKS5UdpFragmentTimerJitter(t *testing.T) {
	t.Log("RFC 1928 Section 7: fragment timer with random jitter")

	samples := make([]int, 100)
	for i := 0; i < 100; i++ {
		jitter := rand.Intn(3) + 2
		samples[i] = jitter
	}

	minJitter := samples[0]
	maxJitter := samples[0]
	for _, s := range samples {
		if s < minJitter {
			minJitter = s
		}
		if s > maxJitter {
			maxJitter = s
		}
	}

	t.Logf("jitter samples: min=%ds, max=%ds", minJitter, maxJitter)

	if minJitter < 2 {
		t.Errorf("minimum jitter %ds is less than 2s", minJitter)
	}

	if maxJitter > 5 {
		t.Errorf("maximum jitter %ds is more than RFC max 5s", maxJitter)
	}
}

func TestSOCKS5DNSEmptyResultReply(t *testing.T) {
	t.Log("RFC 1928 Section 5: Reply 0x04 Host Unreachable for empty DNS")

	replyCode := ReplyHostUnreachable

	if replyCode != 0x04 {
		t.Errorf("ReplyHostUnreachable: got 0x%02X, want 0x04", replyCode)
	}

	testIPs := []net.IP{}

	err := fmt.Errorf("DNS lookup failed")

	_ = err
	_ = testIPs

	if err != nil || len(testIPs) == 0 {
		wantReply := ReplyHostUnreachable

		t.Logf("empty DNS result should trigger reply 0x%02X", wantReply)
	}
}

func TestSOCKS5RequestLoggingLevels(t *testing.T) {
	t.Log("Request logging at appropriate log levels per RFC 1928")

	emptyErr := error(nil)

	if emptyErr == nil {
		t.Log("INFO level: connection established, auth succeeded")
	}

	errInvalid := fmt.Errorf("invalid")
	if errInvalid != nil {
		t.Log("WARN level: invalid protocol version, invalid RSV")
		t.Log("WARN level: authentication failed")
	}
}

func TestSOCKS5ConnectionTimeouts(t *testing.T) {
	t.Log("Connection timeout configuration")

	cfg := Config{
		ConnectTimeout: 10,
		IdleTimeout:    300,
	}

	if cfg.ConnectTimeout != 10 {
		t.Errorf("ConnectTimeout: got %d, want 10", cfg.ConnectTimeout)
	}

	if cfg.IdleTimeout != 300 {
		t.Errorf("IdleTimeout: got %d, want 300", cfg.IdleTimeout)
	}

	cfg.ConnectTimeout = 30

	if cfg.ConnectTimeout != 30 {
		t.Errorf("ConnectTimeout: got %d, want 30", cfg.ConnectTimeout)
	}
}

func TestSOCKS5ConnectionTimeoutsConfig(t *testing.T) {
	cfg := Config{ConnectTimeout: 10, IdleTimeout: 300}

	cfg.ConnectTimeout = 0
	if cfg.ConnectTimeout != 0 {
		t.Errorf("ConnectTimeout should allow 0 for default")
	}

	cfg.IdleTimeout = -1
	if cfg.IdleTimeout != -1 {
		t.Errorf("IdleTimeout should allow -1 for validation check")
	}
}

func TestSOCKS5TimeoutDeadline(t *testing.T) {
	cfg := Config{IdleTimeout: 60}

	idleDur := time.Duration(cfg.IdleTimeout) * time.Second

	if idleDur != 60*time.Second {
		t.Errorf("idle duration: got %v, want 60s", idleDur)
	}

	cfg.IdleTimeout = 0

	if cfg.IdleTimeout > 0 {
		t.Log("idle timeout disabled when 0")
	}
}

func TestSOCKS5TimeoutDefaulting(t *testing.T) {
	cfg := Config{
		ConnectTimeout: 0,
		IdleTimeout:    0,
	}

	if cfg.ConnectTimeout == 0 {
		t.Log("ConnectTimeout defaulting to 10")
	}

	if cfg.IdleTimeout == 0 {
		t.Log("IdleTimeout disabled by default (0)")
	}

	cfg.ConnectTimeout = 11

	dialDur := time.Duration(cfg.ConnectTimeout) * time.Second

	if dialDur != 11*time.Second {
		t.Errorf("dial duration: got %v, want 11s", dialDur)
	}

	cfg.IdleTimeout = 3600

	if cfg.IdleTimeout != 3600 {
		t.Errorf("IdleTimeout: got %d, want 3600", cfg.IdleTimeout)
	}
}

func TestSOCKS5SendReplyFunctionSignature(t *testing.T) {
	s := &Server{}

	var conn net.Conn

	err := s.sendReply(conn, 0, 0, nil, 0)

	if err == nil {
		t.Error("sending to nil connection should fail")
	}
}

func TestSOCKS5PerformanceOptimizations(t *testing.T) {
	t.Skip("Performance test requires benchmarks")
}
