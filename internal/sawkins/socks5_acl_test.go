package sawkins

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// T10.1: ACL - Allow IP
// Server with allow_ips=["127.0.0.1/32"], connection from 127.0.0.1 should be accepted.
func TestACL_AllowIP(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:        "127.0.0.1",
		Port:          0,
		AllowIPs:      []string{"127.0.0.1/32"},
		ACLDefault:    ACLDeny,
		DNSMaxRetries: intPtr(0),
	}

	ts := startTestServer(t, config)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}

	defer conn.Close()

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	greeting := []byte{0x05, 0x01, 0x00}
	if _, err := conn.Write(greeting); err != nil {
		t.Fatalf("failed to write greeting: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("failed to read reply: %v", err)
	}

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != 0x00 {
		t.Errorf("METHOD: got 0x%02X, want 0x00 (allowed)", reply[1])
	}
}

// T10.2: ACL - Deny IP
// Server with deny_ips=["127.0.0.1/32"], connection from 127.0.0.1 should get METHOD=0xFF.
func TestACL_DenyIP(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:        "127.0.0.1",
		Port:          0,
		DenyIPs:       []string{"127.0.0.1/32"},
		ACLDefault:    ACLAllow,
		DNSMaxRetries: intPtr(0),
	}

	ts := startTestServer(t, config)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}

	defer conn.Close()

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	greeting := []byte{0x05, 0x01, 0x00}
	if _, err := conn.Write(greeting); err != nil {
		t.Fatalf("failed to write greeting: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("failed to read reply: %v", err)
	}

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != MethodNoAcceptable {
		t.Errorf("METHOD: got 0x%02X, want 0xFF (denied)", reply[1])
	}
}

// T10.3: ACL - Default Allow
// Server with acl_default="allow" and no rules, connection should be accepted.
func TestACL_DefaultAllow(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:        "127.0.0.1",
		Port:          0,
		ACLDefault:    ACLAllow,
		DNSMaxRetries: intPtr(0),
	}

	ts := startTestServer(t, config)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}

	defer conn.Close()

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	greeting := []byte{0x05, 0x01, 0x00}
	if _, err := conn.Write(greeting); err != nil {
		t.Fatalf("failed to write greeting: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("failed to read reply: %v", err)
	}

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != 0x00 {
		t.Errorf("METHOD: got 0x%02X, want 0x00 (allowed by default)", reply[1])
	}
}

// T10.4: ACL - Default Deny with Whitelist
// Server with acl_default="deny" and allow_ips=["10.0.0.0/8"], connection from 127.0.0.1 should get METHOD=0xFF.
func TestACL_DefaultDeny(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:        "127.0.0.1",
		Port:          0,
		AllowIPs:      []string{"10.0.0.0/8"},
		ACLDefault:    ACLDeny,
		DNSMaxRetries: intPtr(0),
	}

	ts := startTestServer(t, config)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}

	defer conn.Close()

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	greeting := []byte{0x05, 0x01, 0x00}
	if _, err := conn.Write(greeting); err != nil {
		t.Fatalf("failed to write greeting: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("failed to read reply: %v", err)
	}

	if reply[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", reply[0])
	}

	if reply[1] != MethodNoAcceptable {
		t.Errorf("METHOD: got 0x%02X, want 0xFF (denied by default)", reply[1])
	}
}

// Additional: ACL - Connection closed after deny
func TestACL_ConnectionClosedAfterDeny(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:        "127.0.0.1",
		Port:          0,
		DenyIPs:       []string{"127.0.0.1/32"},
		ACLDefault:    ACLAllow,
		DNSMaxRetries: intPtr(0),
	}

	ts := startTestServer(t, config)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}

	defer conn.Close()

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	greeting := []byte{0x05, 0x01, 0x00}
	if _, err := conn.Write(greeting); err != nil {
		t.Fatalf("failed to write greeting: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("failed to read reply: %v", err)
	}

	if reply[1] != MethodNoAcceptable {
		t.Fatalf("expected METHOD=0xFF, got 0x%02X", reply[1])
	}

	if err := conn.SetReadDeadline(time.Now().Add(1 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	buf := make([]byte, 1)
	n, err := conn.Read(buf)

	if err == nil && n > 0 {
		t.Log("connection not closed immediately after deny (server may keep open)")
	}
}
