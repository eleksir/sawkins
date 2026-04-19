package dotresolver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"sawkins/internal/dnswire"
	"sawkins/internal/resolver"
)

// generateTestCert creates a self-signed TLS certificate for testing.
func generateTestCert(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create cert: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse cert: %v", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{cert.Raw},
		PrivateKey:  key,
	}
}

func TestBuildDNSQuery(t *testing.T) {
	t.Log("RFC 1035 Section 4.1: DNS Message Format")

	query := dnswire.BuildQuery("example.com", dnswire.TypeA)

	if len(query) < 12 {
		t.Fatalf("query too short: %d bytes", len(query))
	}

	if query[2]&0x80 != 0 {
		t.Error("QR bit should be 0 (query)")
	}

	qdcount := binary.BigEndian.Uint16(query[4:6])
	if qdcount != 1 {
		t.Errorf("QDCOUNT = %d, want 1", qdcount)
	}
}

func TestParseDNSResponse_ValidA(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.3: A Record Parsing")

	packet := dnswire.BuildPacket(0x0001, 0,
		[]dnswire.Question{{Name: "example.com", QType: 1, QClass: 1}},
		[]dnswire.RR{{Name: "example.com", RType: 1, RClass: 1, TTL: 300, RData: []byte{147, 20, 37, 106}}},
	)

	result, err := parseDNSResponse(packet)
	if err != nil {
		t.Fatalf("parseDNSResponse failed: %v", err)
	}

	if len(result.A) != 1 {
		t.Fatalf("expected 1 A record, got %d", len(result.A))
	}
}

func TestParseDNSResponse_CNAMEChain(t *testing.T) {
	t.Log("RFC 1035 Section 3.2.2: CNAME Record Parsing")

	cnameTarget := dnswire.BuildName("www.example.com")
	rs := []dnswire.RR{
		{Name: "example.com", RType: 5, RClass: 1, TTL: 300, RData: cnameTarget},
		{Name: "www.example.com", RType: 1, RClass: 1, TTL: 300, RData: []byte{147, 20, 37, 106}},
	}

	packet := dnswire.BuildPacket(0x0001, 0,
		[]dnswire.Question{{Name: "example.com", QType: 1, QClass: 1}},
		rs,
	)

	result, err := parseDNSResponse(packet)
	if err != nil {
		t.Fatalf("parseDNSResponse failed: %v", err)
	}

	if len(result.CNAMEs) != 1 {
		t.Fatalf("expected 1 CNAME, got %d", len(result.CNAMEs))
	}

	if len(result.A) != 1 {
		t.Fatalf("expected 1 A record, got %d", len(result.A))
	}
}

func TestParseDNSResponse_RCODE_NXDOMAIN(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: RCODE 3 = NXDOMAIN")

	packet := dnswire.BuildPacket(0x0001, 3,
		[]dnswire.Question{{Name: "nonexistent.com", QType: 1, QClass: 1}},
		[]dnswire.RR{},
	)

	_, err := parseDNSResponse(packet)
	if !errors.Is(err, resolver.ErrNxDomain) {
		t.Fatalf("expected ErrNxDomain, got %v", err)
	}
}

func TestParseDNSResponse_RCODE_SERVFAIL(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: RCODE 2 = Server Failure")

	packet := dnswire.BuildPacket(0x0001, 2,
		[]dnswire.Question{{Name: "example.com", QType: 1, QClass: 1}},
		[]dnswire.RR{},
	)

	_, err := parseDNSResponse(packet)
	if !errors.Is(err, resolver.ErrServFail) {
		t.Fatalf("expected ErrServFail, got %v", err)
	}
}

func TestParseDNSResponse_RCODE_REFUSED(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: RCODE 5 = Refused")

	packet := dnswire.BuildPacket(0x0001, 5,
		[]dnswire.Question{{Name: "example.com", QType: 1, QClass: 1}},
		[]dnswire.RR{},
	)

	_, err := parseDNSResponse(packet)
	if !errors.Is(err, resolver.ErrRefused) {
		t.Fatalf("expected ErrRefused, got %v", err)
	}
}

func TestParseDNSResponse_ValidAAAA(t *testing.T) {
	t.Log("RFC 3596: AAAA Record Parsing")

	rs := []dnswire.RR{
		{Name: "example.com", RType: 28, RClass: 1, TTL: 300, RData: []byte{
			0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		}},
	}

	packet := dnswire.BuildPacket(0x0001, 0,
		[]dnswire.Question{{Name: "example.com", QType: 28, QClass: 1}},
		rs,
	)

	result, err := parseDNSResponse(packet)
	if err != nil {
		t.Fatalf("parseDNSResponse failed: %v", err)
	}

	if len(result.AAAA) != 1 {
		t.Fatalf("expected 1 AAAA record, got %d", len(result.AAAA))
	}

	if result.AAAA[0].TTL != 300*time.Second {
		t.Errorf("TTL = %v, want 300s", result.AAAA[0].TTL)
	}
}

func TestResolve_Timeout(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping timeout test in short mode")
	}

	r, err := New(Config{
		Servers:    []string{"192.0.2.1"},
		Timeout:    50 * time.Millisecond,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	_, err = r.Resolve(ctx, "example.com")
	elapsed := time.Since(start)

	if err == nil {
		t.Error("expected error for timeout")
	}

	if elapsed > 500*time.Millisecond {
		t.Errorf("resolve took %v, should have timed out around 50ms", elapsed)
	}
}

func TestDialTLS_ContextTimeout(t *testing.T) {
	t.Log("dialTLS respects context timeout: TCP dial and TLS handshake bounded by resolver timeout")

	r, err := New(Config{
		Servers: []string{"192.0.2.1"},
		Timeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	// Use a very long parent context — the resolver's own 50ms timeout
	// is what should trigger first, not the parent's.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()

	_, err = r.dialTLS(ctx, "192.0.2.1:853")

	elapsed := time.Since(start)

	if err == nil {
		t.Error("expected error for timeout")
	}

	if elapsed > 500*time.Millisecond {
		t.Errorf("dialTLS took %v, should have timed out around 50ms", elapsed)
	}
}

func TestDialTLS_ContextCancel(t *testing.T) {
	t.Log("dialTLS stops immediately on context cancellation")

	r, err := New(Config{
		Servers: []string{"8.8.8.8"},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()

	_, err = r.dialTLS(ctx, "8.8.8.8:853")

	elapsed := time.Since(start)

	if err == nil {
		t.Error("expected error for cancellation")
	}

	if elapsed > 100*time.Millisecond {
		t.Errorf("dialTLS took %v, should have returned immediately on cancelled context", elapsed)
	}
}

func TestDialTLS_HandshakeTimeout(t *testing.T) {
	t.Log("TLS handshake is bounded by resolver timeout, not parent context timeout")

	// Set up a server that accepts TCP but delays TLS handshake
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		// Accept TCP but never respond to TLS handshake
		conn.Close()
		close(done)
	}()

	r, err2 := New(Config{
		Servers: []string{ln.Addr().String()},
		Timeout: 50 * time.Millisecond,
	})
	if err2 != nil {
		t.Fatalf("New failed: %v", err2)
	}
	defer r.Close()

	// Parent context gives 10s — but resolver's 50ms should trigger first
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()

	_, err = r.dialTLS(ctx, ln.Addr().String())

	elapsed := time.Since(start)

	<-done

	if elapsed > 500*time.Millisecond {
		t.Errorf("dialTLS took %v, should have timed out around 50ms", elapsed)
	}
}

func TestResolve_Cancel(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping cancel test in short mode")
	}

	r, err := New(Config{
		Servers: []string{"8.8.8.8"},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = r.Resolve(ctx, "example.com")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestParseDomainName_Root(t *testing.T) {
	data := []byte{0x00}
	name, _, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Fatal("parseDomainName failed for root")
	}
	if name != "" {
		t.Errorf("name = %q, want \"\"", name)
	}
}

func TestParseDomainName_Simple(t *testing.T) {
	data := dnswire.BuildName("example.com")
	name, _, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Fatal("parseDomainName failed")
	}
	if name != "example.com" {
		t.Errorf("name = %q, want example.com", name)
	}
}

func TestParseDomainName_Compression(t *testing.T) {
	baseName := dnswire.BuildName("example.com")
	wwwName := dnswire.BuildName("www.example.com")

	data := append(baseName, wwwName...)
	ptr := []byte{0xC0, 0x00}
	data = append(data, ptr...)

	name, _, ok := parseDomainNameTuple(data, len(baseName))
	if !ok {
		t.Fatal("parseDomainName failed")
	}
	if name != "www.example.com" {
		t.Errorf("name = %q, want www.example.com", name)
	}
}

func TestParseDomainName_MaxLength(t *testing.T) {
	// 125 one-octet labels plus "com" need exactly 255 wire bytes including the root octet.
	longName := strings.Repeat("a.", 125) + "com"
	data := dnswire.BuildName(longName)

	_, _, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Error("parseDomainName failed for max-length name")
	}
}

func TestNew(t *testing.T) {
	t.Log("New: Should create resolver with valid configuration")

	r, err := New(Config{
		Servers: []string{"dns.google"},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	servers := r.Servers()
	if len(servers) != 1 {
		t.Errorf("expected 1 server, got %d", len(servers))
	}
}

func TestNew_WithPort(t *testing.T) {
	r, err := New(Config{
		Servers: []string{"dns.google:853"},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	servers := r.Servers()
	if servers[0] != "dns.google:853" {
		t.Errorf("server = %q, want dns.google:853", servers[0])
	}
}

func TestNew_NoServers(t *testing.T) {
	_, err := New(Config{})
	if err == nil {
		t.Fatal("expected error with no servers")
	}
}

func TestResolve_CancelDuringRead(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping in short mode")
	}

	t.Log("Context cancellation during TLS read returns immediately")

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{generateTestCert(t)},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	serverDone := make(chan struct{})

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)

		// Don't write response — client read will block

		close(serverDone)
	}()

	r, err := New(Config{
		Servers: []string{ln.Addr().String()},
		Timeout: 5 * time.Second,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)

	go func() {
		_, err := r.Resolve(ctx, "example.com")
		errCh <- err
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("expected context.Canceled, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Resolve to return after cancellation")
	}

	<-serverDone
}

func BenchmarkBuildDNSQuery(b *testing.B) {
	for i := 0; i < b.N; i++ {
		dnswire.BuildQuery("www.example.com", dnswire.TypeA)
	}
}

func BenchmarkParseDNSResponse(b *testing.B) {
	packet := dnswire.BuildPacket(0x0001, 0,
		[]dnswire.Question{{Name: "example.com", QType: 1, QClass: 1}},
		[]dnswire.RR{{Name: "example.com", RType: 1, RClass: 1, TTL: 300, RData: []byte{147, 20, 37, 106}}},
	)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parseDNSResponse(packet)
	}
}

func TestResolveQuery_WritesLengthPrefixedQuery(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping in short mode")
	}

	t.Log("RFC 7858 Section 3.3: DoT messages use the RFC 1035 4.2.2 two-octet length field")

	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 300, RData: []byte{147, 20, 37, 106}}},
	)

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{generateTestCert(t)},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	receivedCh := make(chan []byte, 1)

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		header := make([]byte, 2)
		if _, readErr := io.ReadFull(conn, header); readErr != nil {
			return
		}

		msgLen := int(binary.BigEndian.Uint16(header))
		msg := make([]byte, msgLen)

		if _, readErr := io.ReadFull(conn, msg); readErr != nil {
			return
		}

		receivedCh <- msg

		binary.BigEndian.PutUint16(response[0:2], binary.BigEndian.Uint16(msg[0:2]))

		framed, frameErr := dnswire.EncodeLengthPrefixed(response)
		if frameErr != nil {
			return
		}

		_, _ = conn.Write(framed)
	}()

	r, err := New(Config{
		Servers:   []string{ln.Addr().String()},
		Timeout:   5 * time.Second,
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	defer r.Close()

	query := dnswire.BuildQuery("example.com", dnswire.TypeA)

	if _, err := r.resolveQuery(context.Background(), ln.Addr().String(), query); err != nil {
		t.Fatalf("resolveQuery failed: %v", err)
	}

	select {
	case msg := <-receivedCh:
		if len(msg) < 12 {
			t.Fatalf("query message too short: %d bytes", len(msg))
		}

		if got := binary.BigEndian.Uint16(msg[4:6]); got != 1 {
			t.Fatalf("QDCOUNT = %d, want 1", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server never received a length-prefixed DNS message")
	}
}

// parseDomainNameTuple adapts dnswire.ParseDomainName to the tuple form these tests assert against.
func parseDomainNameTuple(data []byte, offset int) (string, int, bool) {
	parsed := dnswire.ParseDomainName(data, offset)

	return parsed.Name, parsed.Next, parsed.OK
}

func TestFormatServerAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		server string
		want   string
	}{
		{server: "192.0.2.1", want: "192.0.2.1:853"},
		{server: "192.0.2.1:8853", want: "192.0.2.1:8853"},
		{server: "dns.example.com", want: "dns.example.com:853"},
		{server: "2001:db8::1", want: "[2001:db8::1]:853"},
		{server: "[2001:db8::1]", want: "[2001:db8::1]:853"},
		{server: "[2001:db8::1]:8853", want: "[2001:db8::1]:8853"},
	}

	for _, tc := range tests {
		t.Run(tc.server, func(t *testing.T) {
			t.Parallel()

			if got := formatServerAddress(tc.server); got != tc.want {
				t.Fatalf("formatServerAddress(%q) = %q, want %q", tc.server, got, tc.want)
			}
		})
	}
}

type testTimeoutError struct{}

func (testTimeoutError) Error() string   { return "timeout" }
func (testTimeoutError) Timeout() bool   { return true }
func (testTimeoutError) Temporary() bool { return false }

func TestNextServer_SkipsCooledServer(t *testing.T) {
	r, err := New(Config{Servers: []string{"127.0.0.1:853", "127.0.0.1:8853"}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	r.markServerFailed(0)

	for range 6 {
		if r.nextServer() == 0 {
			t.Fatal("nextServer() returned a server in failure cooldown")
		}
	}
}

func TestNextServer_AllCooledFallsBack(t *testing.T) {
	r, err := New(Config{Servers: []string{"127.0.0.1:853", "127.0.0.1:8853"}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	r.markServerFailed(0)
	r.markServerFailed(1)

	seen := make(map[int]bool)

	for range 4 {
		seen[r.nextServer()] = true
	}

	if len(seen) != 2 {
		t.Fatalf("nextServer() fell back to %d of 2 servers, want to keep rotating", len(seen))
	}
}

func TestMarkServerHealthy_ClearsCooldown(t *testing.T) {
	r, err := New(Config{Servers: []string{"127.0.0.1:853"}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	r.markServerFailed(0)
	r.markServerHealthy(0)

	if got := r.failUntil[0].Load(); got != 0 {
		t.Fatalf("failUntil = %d, want 0", got)
	}
}

func TestIsTransportFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil},
		{name: "unreachable", err: fmt.Errorf("dial: %w", resolver.ErrUnreachable), want: true},
		{name: "timeout", err: testTimeoutError{}, want: true},
		{name: "server failure RCODE", err: resolver.ErrServFail},
		{name: "negative TTL", err: &resolver.NegativeTTLError{Err: resolver.ErrNxDomain}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransportFailure(tc.err); got != tc.want {
				t.Fatalf("isTransportFailure(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestResolve_MarksUnreachableServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}

	addr := ln.Addr().String()

	if err := ln.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	r, err := New(Config{
		Servers:    []string{addr},
		MaxRetries: 1,
		Timeout:    2 * time.Second,
		TLSConfig:  &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if _, err := r.Resolve(context.Background(), "example.com"); err == nil {
		t.Fatal("Resolve() error = nil, want a dial failure")
	}

	if got := r.failUntil[0].Load(); got <= time.Now().UnixNano() {
		t.Fatalf("unreachable server was not put in cooldown (failUntil = %d)", got)
	}
}

// BenchmarkParseDNSResponse_MultiRecord measures a response with eight A records, where the
// transport result slices can be sized from the parsed count instead of growing through append.
func BenchmarkParseDNSResponse_MultiRecord(b *testing.B) {
	answers := make([]dnswire.RR, 8)
	for i := range answers {
		answers[i] = dnswire.RR{
			Name:   "example.com",
			RType:  dnswire.TypeA,
			RClass: dnswire.ClassIN,
			TTL:    300,
			RData:  []byte{192, 0, 2, byte(i + 1)},
		}
	}

	packet := dnswire.BuildPacket(1, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		answers,
	)

	b.ReportAllocs()

	for b.Loop() {
		_, _ = parseDNSResponse(packet)
	}
}
