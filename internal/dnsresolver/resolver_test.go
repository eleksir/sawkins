package dnsresolver

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"sawkins/internal/dnswire"
	"sawkins/internal/resolver"
)

func TestBuildDNSQuery(t *testing.T) {
	t.Log("RFC 1035 Section 4.1: DNS Message Format")

	tests := []struct {
		name     string
		hostname string
	}{
		{"simple", "example.com"},
		{"subdomain", "www.example.com"},
		{"deep", "a.b.c.example.com"},
		{"single", "localhost"},
		{"trailing", "example.com."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			query := dnswire.BuildQuery(tt.hostname, dnswire.TypeA)

			if len(query) < 12 {
				t.Fatalf("query too short: %d bytes", len(query))
			}

			if query[2]&0x80 != 0 {
				t.Error("QR bit should be 0 (query)")
			}

			if query[2] != 0x01 {
				t.Errorf("RD bit should be 1, got 0x%02x", query[2])
			}

			qdcount := binary.BigEndian.Uint16(query[4:6])
			if qdcount != 1 {
				t.Errorf("QDCOUNT = %d, want 1", qdcount)
			}
		})
	}
}

func TestBuildDNSQuery_RandomID(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: Query ID should be random")

	ids := make(map[uint16]bool)
	for i := 0; i < 100; i++ {
		query := dnswire.BuildQuery("example.com", dnswire.TypeA)
		if len(query) < 2 {
			t.Fatal("query too short")
		}

		id := binary.BigEndian.Uint16(query[:2])
		ids[id] = true
	}

	if len(ids) < 90 {
		t.Errorf("only %d unique IDs in 100 queries", len(ids))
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

	if result.A[0].TTL != 300*time.Second {
		t.Errorf("TTL = %v, want 300s", result.A[0].TTL)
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
}

func TestParseDNSResponse_MultipleA(t *testing.T) {
	t.Log("RFC 1035: Multiple Answer Records")

	rs := []dnswire.RR{
		{Name: "example.com", RType: 1, RClass: 1, TTL: 300, RData: []byte{147, 20, 37, 106}},
		{Name: "example.com", RType: 1, RClass: 1, TTL: 300, RData: []byte{139, 100, 117, 221}},
		{Name: "example.com", RType: 1, RClass: 1, TTL: 300, RData: []byte{42, 6, 40, 0}},
	}

	packet := dnswire.BuildPacket(0x0001, 0,
		[]dnswire.Question{{Name: "example.com", QType: 1, QClass: 1}},
		rs,
	)

	result, err := parseDNSResponse(packet)
	if err != nil {
		t.Fatalf("parseDNSResponse failed: %v", err)
	}

	if len(result.A) != 3 {
		t.Fatalf("expected 3 A records, got %d", len(result.A))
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

	if result.CNAMEs[0] != "www.example.com" {
		t.Errorf("CNAME = %q, want www.example.com", result.CNAMEs[0])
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
	t.Log("RFC 1035 Section 4.1.1: RCODE 2 = SERVFAIL")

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
	t.Log("RFC 1035 Section 4.1.1: RCODE 5 = REFUSED")

	packet := dnswire.BuildPacket(0x0001, 5,
		[]dnswire.Question{{Name: "example.com", QType: 1, QClass: 1}},
		[]dnswire.RR{},
	)

	_, err := parseDNSResponse(packet)
	if !errors.Is(err, resolver.ErrRefused) {
		t.Fatalf("expected ErrRefused, got %v", err)
	}
}

func TestParseDNSResponse_Truncated(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: TC bit indicates truncation")

	packet := []byte{0x00, 0x01, 0x82, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

	if _, err := parseDNSResponse(packet); !errors.Is(err, resolver.ErrTruncated) {
		t.Fatalf("parseDNSResponse() error = %v, want resolver.ErrTruncated", err)
	}
}

func TestParseDNSResponse_TooShort(t *testing.T) {
	t.Log("RFC 1035: Response shorter than 12 bytes")

	for _, packet := range [][]byte{
		{0x00, 0x01},
		{0x00, 0x01, 0x81},
		{0x00, 0x01, 0x81, 0x80, 0x00},
	} {
		_, err := parseDNSResponse(packet)
		if err == nil {
			t.Errorf("expected error for %d-byte packet", len(packet))
		}
	}
}

func TestParseDomainName_Root(t *testing.T) {
	t.Log("RFC 1035: Root domain")

	data := []byte{0x00}
	name, offset, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Fatal("parseDomainName failed for root")
	}
	if name != "" {
		t.Errorf("name = %q, want empty string for root", name)
	}
	if offset != 1 {
		t.Errorf("offset = %d, want 1", offset)
	}
}

func TestParseDomainName_Simple(t *testing.T) {
	t.Log("RFC 1035: Simple domain name")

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
	t.Log("RFC 1035 Section 4.1.4: Message Compression")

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

func TestParseDomainName_CompressionLoop(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Self-referencing pointer should fail")

	data := []byte{0xC0, 0x00}

	_, _, ok := parseDomainNameTuple(data, 0)
	if ok {
		t.Error("expected failure for self-referencing pointer")
	}
}

func TestParseDomainName_MaxLength(t *testing.T) {
	t.Log("RFC 1035 Section 2.3.4: Maximum domain name length")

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
		Servers: []string{"8.8.8.8"},
		Timeout: 2 * time.Second,
		UseTCP:  false,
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
	t.Log("New: Should handle servers with port")

	r, err := New(Config{
		Servers: []string{"8.8.8.8:53"},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	servers := r.Servers()
	if servers[0] != "8.8.8.8:53" {
		t.Errorf("server = %q, want 8.8.8.8:53", servers[0])
	}
}

func TestNew_NoServers(t *testing.T) {
	t.Log("New: Should fail with no servers")

	_, err := New(Config{})
	if err == nil {
		t.Fatal("expected error with no servers")
	}
}

func TestResolve_Timeout(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping timeout test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()

	r, err := New(Config{
		Servers: []string{"192.0.2.1"},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	_, err = r.Resolve(ctx, "example.com")
	if err == nil {
		t.Error("expected timeout error")
	}
}

func TestResolve_Cancel(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping cancel test in short mode")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r, err := New(Config{
		Servers: []string{"8.8.8.8"},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	_, err = r.Resolve(ctx, "example.com")
	if err == nil {
		t.Error("expected cancellation error")
	}
}

func TestHealth(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping health check in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := New(Config{
		Servers: []string{"8.8.8.8"},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	err = r.Health(ctx)
	if err != nil {
		t.Logf("Health check warning: %v", err)
	}
}

func TestResolve_UDP(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := New(Config{
		Servers: []string{"8.8.8.8"},
		UseTCP:  false,
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	result, err := r.Resolve(ctx, "google.com")
	if err != nil {
		t.Logf("Resolve failed: %v", err)
		return
	}

	if len(result.A) == 0 && len(result.AAAA) == 0 {
		t.Error("expected at least one address")
	}
}

func TestResolve_TCP(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := New(Config{
		Servers: []string{"8.8.8.8"},
		UseTCP:  true,
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	result, err := r.Resolve(ctx, "google.com")
	if err != nil {
		t.Logf("Resolve failed: %v", err)
		return
	}

	if len(result.A) == 0 && len(result.AAAA) == 0 {
		t.Error("expected at least one address")
	}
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

func BenchmarkParseDomainName(b *testing.B) {
	data := dnswire.BuildName("www.example.com")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parseDomainNameTuple(data, 0)
	}
}

// startUDPTestServer starts a local UDP server that responds with a valid
// DNS A record for "example.com" → 93.184.216.34.
func startUDPTestServer(t *testing.T) (string, func()) {
	t.Helper()

	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr failed: %v", err)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}

	go func() {
		buf := make([]byte, 512)

		for {
			n, clientAddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}

			if n < 12 {
				continue
			}

			id := binary.BigEndian.Uint16(buf[0:2])

			// Parse QTYPE at variable offset after QNAME in question section
			qnameLen := 0

			for i := 12; i < n && buf[i] != 0; i += int(buf[i]) + 1 {
				qnameLen = i + int(buf[i]) + 1
			}

			qtype := binary.BigEndian.Uint16(buf[qnameLen+1 : qnameLen+3])

			var resp []byte

			if qtype == 28 {
				resp = dnswire.BuildPacket(id, 0x8180,
					[]dnswire.Question{{Name: "example.com", QType: 28, QClass: 1}},
					[]dnswire.RR{{Name: "example.com", RType: 28, RClass: 1, TTL: 300, RData: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")}},
				)
			} else {
				resp = dnswire.BuildPacket(id, 0x8180,
					[]dnswire.Question{{Name: "example.com", QType: 1, QClass: 1}},
					[]dnswire.RR{{Name: "example.com", RType: 1, RClass: 1, TTL: 300, RData: net.IP{93, 184, 216, 34}}},
				)
			}

			_, err = conn.WriteToUDP(resp, clientAddr)
			if err != nil {
				return
			}
		}
	}()

	cleanup := func() {
		conn.Close()
	}

	return conn.LocalAddr().String(), cleanup
}

func TestResolveUDP_LocalServer(t *testing.T) {
	t.Log("resolveUDP: full round-trip with local UDP server")

	addr, cleanup := startUDPTestServer(t)
	defer cleanup()

	r, err := New(Config{
		Servers: []string{addr},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}

	if len(result.A) != 1 {
		t.Fatalf("expected 1 A record, got %d", len(result.A))
	}

	if !result.A[0].Addr.Equal(net.IPv4(93, 184, 216, 34)) {
		t.Errorf("unexpected A IP: %v", result.A[0].Addr)
	}

	if len(result.AAAA) != 1 {
		t.Fatalf("expected 1 AAAA record, got %d", len(result.AAAA))
	}

	if !result.AAAA[0].Addr.Equal(net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")) {
		t.Errorf("unexpected AAAA IP: %v", result.AAAA[0].Addr)
	}
}

func TestResolveUDP_LocalServer_Timeout(t *testing.T) {
	t.Log("resolveUDP: read deadline causes timeout with unresponsive server")

	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr failed: %v", err)
	}

	ln, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer ln.Close()

	// Accept packets silently — never respond, so the read deadline fires.
	go func() {
		buf := make([]byte, 512)
		for {
			_, _, err := ln.ReadFromUDP(buf)
			if err != nil {
				return
			}
		}
	}()

	r, err := New(Config{
		Servers:    []string{ln.LocalAddr().String()},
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
		t.Fatal("expected timeout error")
	}

	if elapsed > 500*time.Millisecond {
		t.Errorf("resolve took %v, should have timed out around 50ms", elapsed)
	}
}

func TestHealth_LocalServer(t *testing.T) {
	t.Log("Health: full round-trip with local UDP server")

	addr, cleanup := startUDPTestServer(t)
	defer cleanup()

	r, err := New(Config{
		Servers: []string{addr},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	err = r.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
}

func TestHealth_NoServers(t *testing.T) {
	t.Log("Health: returns error when no servers configured")

	r, err := New(Config{
		Servers: []string{"127.0.0.1:53"},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	// Override servers to empty slice to trigger the check.
	r.servers = []string{}

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	err = r.Health(ctx)
	if err == nil {
		t.Fatal("expected error for no servers")
	}
}

func TestResolveUDP_ContextCancel(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping in short mode")
	}

	t.Log("Context cancellation during UDP read returns immediately")

	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("resolve failed: %v", err)
	}

	serverConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer serverConn.Close()

	serverDone := make(chan struct{})

	go func() {
		buf := make([]byte, 4096)
		_, _, _ = serverConn.ReadFromUDP(buf)

		// Don't respond — client read will block

		close(serverDone)
	}()

	r, err := New(Config{
		Servers:    []string{serverConn.LocalAddr().String()},
		Timeout:    10 * time.Second,
		MaxRetries: 1,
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

	time.Sleep(50 * time.Millisecond)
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

// parseDomainNameTuple adapts dnswire.ParseDomainName to the tuple form these tests assert against.
func parseDomainNameTuple(data []byte, offset int) (string, int, bool) {
	parsed := dnswire.ParseDomainName(data, offset)

	return parsed.Name, parsed.Next, parsed.OK
}

// TestNew_BareIPv6ServerGetsDefaultPort reproduces F-129: a bare IPv6 dns_resolvers entry was kept
// unbracketed because any string with ":" was treated as host:port, so every dial failed.
func TestNew_BareIPv6ServerGetsDefaultPort(t *testing.T) {
	tests := []struct {
		name   string
		server string
		want   string
	}{
		{"bare IPv6", "2001:4860:4860::8888", "[2001:4860:4860::8888]:53"},
		{"bracketed IPv6 without port", "[2001:4860:4860::8888]", "[2001:4860:4860::8888]:53"},
		{"IPv6 with port", "[2001:4860:4860::8888]:5353", "[2001:4860:4860::8888]:5353"},
		{"IPv4 without port", "8.8.8.8", "8.8.8.8:53"},
		{"hostname without port", "dns.example", "dns.example:53"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(Config{Servers: []string{tc.server}})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			if got := r.servers[0]; got != tc.want {
				t.Errorf("server = %q, want %q", got, tc.want)
			}
		})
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
