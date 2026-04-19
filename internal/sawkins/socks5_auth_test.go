package sawkins

import (
	"strings"
	"testing"
	"time"
)

// T4.1: Successful Authentication
// RFC Ref: RFC 1929 §3, VER=0x01, valid credentials
func TestAuth_Successful(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "testpass",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := buildAuthRequest("testuser", "testpass")
	authReply := sendAndReceive(t, conn, authReq, 2)

	if authReply[0] != 0x01 {
		t.Errorf("auth VER: got 0x%02X, want 0x01", authReply[0])
	}

	if authReply[1] != 0x00 {
		t.Errorf("auth STATUS: got 0x%02X, want 0x00", authReply[1])
	}
}

// T4.2: Failed Authentication - Wrong Password
// RFC Ref: RFC 1929 §3, "A STATUS of X'00' indicates success, X'FF' indicates failure"
func TestAuth_WrongPassword(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "correct",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := buildAuthRequest("testuser", "wrongpass")
	authReply := sendAndReceive(t, conn, authReq, 2)

	if authReply[1] != 0xFF {
		t.Errorf("auth STATUS: got 0x%02X, want 0xFF", authReply[1])
	}
}

// T4.14: Connection must be closed after authentication failure (RFC 1929 §2)
// RFC Ref: RFC 1929 §2, after failure server MUST close the connection.
func TestAuth_ConnectionClosedAfterFailure(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "correct",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := buildAuthRequest("testuser", "wrongpass")
	authReply := sendAndReceive(t, conn, authReq, 2)

	if authReply[1] != 0xFF {
		t.Fatalf("expected auth failure, got STATUS=0x%02X", authReply[1])
	}

	assertConnectionClosed(t, conn)
}

// T4.3: Failed Authentication - Wrong Username
// RFC Ref: RFC 1929 §3
func TestAuth_WrongUsername(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "correct",
		Password: "correct",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := buildAuthRequest("wronguser", "correct")
	authReply := sendAndReceive(t, conn, authReq, 2)

	if authReply[1] != 0xFF {
		t.Errorf("auth STATUS: got 0x%02X, want 0xFF", authReply[1])
	}
}

// T4.4: Invalid Authentication Version
// RFC Ref: RFC 1929 §3, VER field must be X'01'
func TestAuth_InvalidVersion(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "testpass",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := []byte{0x02, 0x08}
	authReq = append(authReq, []byte("testuser")...)
	authReq = append(authReq, 0x08)
	authReq = append(authReq, []byte("testpass")...)

	sendBytes(t, conn, authReq)

	assertConnectionClosed(t, conn)
}

// T4.5: Minimum Length Credentials (1 byte each)
// RFC Ref: RFC 1929 §3, ULEN and PLEN are 1 to 255
func TestAuth_MinimumLengthCredentials(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "a",
		Password: "b",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := buildAuthRequest("a", "b")
	authReply := sendAndReceive(t, conn, authReq, 2)

	if authReply[1] != 0x00 {
		t.Errorf("auth STATUS: got 0x%02X, want 0x00", authReply[1])
	}
}

// T4.6: Maximum Length Credentials (255 bytes each)
// RFC Ref: RFC 1929 §3, max 255 bytes for username and password
func TestAuth_MaximumLengthCredentials(t *testing.T) {
	t.Parallel()

	username := strings.Repeat("A", 255)
	password := strings.Repeat("B", 255)

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: username,
		Password: password,
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := buildAuthRequest(username, password)
	authReply := sendAndReceive(t, conn, authReq, 2)

	if authReply[1] != 0x00 {
		t.Errorf("auth STATUS: got 0x%02X, want 0x00", authReply[1])
	}
}

// T4.7: Empty Username (ULEN=0)
// RFC Ref: RFC 1929 §3, ULEN 1-255 (RFC: "MUST be between 1 and 255")
func TestAuth_EmptyUsername(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "testpass",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := []byte{0x01, 0x00, 0x08}
	authReq = append(authReq, []byte("testpass")...)

	sendBytes(t, conn, authReq)

	assertConnectionClosed(t, conn)
}

// T4.8: Empty Password (PLEN=0)
// RFC Ref: RFC 1929 §3, PLEN 1-255 (RFC: "MUST be between 1 and 255")
func TestAuth_EmptyPassword(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "testpass",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := []byte{0x01, 0x08}
	authReq = append(authReq, []byte("testuser")...)
	authReq = append(authReq, 0x00)

	sendBytes(t, conn, authReq)

	assertConnectionClosed(t, conn)
}

// T4.9: Truncated Authentication Request
// RFC Ref: RFC 1929 §3, complete request needed
func TestAuth_TruncatedRequest(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "testpass",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := []byte{0x01, 0x08, 't', 'e', 's', 't'}
	sendBytes(t, conn, authReq)

	buf := make([]byte, 2)
	n := readWithTimeout(t, conn, buf, 2*time.Second)

	if n > 0 {
		t.Errorf("expected no reply, got %d bytes", n)
	}
}

// T4.10: Special Characters in Credentials
// RFC Ref: RFC 1929 §3, UNAME and PASSWD are byte arrays
func TestAuth_SpecialCharacters(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "user with spaces",
		Password: "p@ss w0rd!",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := buildAuthRequest("user with spaces", "p@ss w0rd!")
	authReply := sendAndReceive(t, conn, authReq, 2)

	if authReply[1] != 0x00 {
		t.Errorf("auth STATUS: got 0x%02X, want 0x00", authReply[1])
	}
}

// T4.11: Empty Username and Password (ULEN=0, PLEN=0) - Edge Case
// RFC Ref: RFC 1929 §3, RFC: "MUST be between 1 and 255"
func TestAuth_EmptyUsernameAndPassword(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "testpass",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := []byte{0x01, 0x00, 0x00}
	sendBytes(t, conn, authReq)

	assertConnectionClosed(t, conn)
}

// T4.12: Empty Username with Valid Password - Edge Case
// RFC Ref: RFC 1929 §3
func TestAuth_EmptyUsernameValidPassword(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "testpass",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := []byte{0x01, 0x00, 0x08}
	authReq = append(authReq, []byte("testpass")...)

	sendBytes(t, conn, authReq)

	assertConnectionClosed(t, conn)
}

// T4.13: Valid Username with Empty Password - Edge Case
// RFC Ref: RFC 1929 §3
func TestAuth_ValidUsernameEmptyPassword(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:   "127.0.0.1",
		Port:     0,
		Username: "testuser",
		Password: "testpass",
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x02, 0x00, 0x02}
	reply := sendAndReceive(t, conn, greeting, 2)

	if reply[1] != 0x02 {
		t.Fatalf("expected auth method 0x02, got 0x%02X", reply[1])
	}

	authReq := []byte{0x01, 0x08}
	authReq = append(authReq, []byte("testuser")...)
	authReq = append(authReq, 0x00)

	sendBytes(t, conn, authReq)

	assertConnectionClosed(t, conn)
}
