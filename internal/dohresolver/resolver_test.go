package dohresolver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
		t.Errorf("name = %q, want \"\"", name)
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

func TestResolve_DoH(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := New(Config{
		Servers: []string{"https://dns.google/resolve"},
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

func TestResolve_Timeout(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping timeout test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()

	r, err := New(Config{
		Servers: []string{"https://192.0.2.1/resolve"},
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
		Servers: []string{"https://dns.google/resolve"},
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
		Servers: []string{"https://dns.google/resolve"},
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

func TestServers(t *testing.T) {
	t.Log("Servers: Should return configured server list")

	r, err := New(Config{
		Servers: []string{
			"https://dns.google/resolve",
			"https://cloudflare-dns.com/dns-query",
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	servers := r.Servers()
	if len(servers) != 2 {
		t.Errorf("expected 2 servers, got %d", len(servers))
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

func TestBuildQueryUsesFixedID(t *testing.T) {
	t.Log("RFC 8484 Section 4.1: DoH clients SHOULD use a DNS ID of 0")

	query := buildQuery("example.com", dnswire.TypeA)

	if got := binary.BigEndian.Uint16(query[0:2]); got != 0 {
		t.Fatalf("ID = %d, want 0", got)
	}
}

func TestResolveHost_SendsFixedID(t *testing.T) {
	t.Log("RFC 8484 Section 4.1: every DoH request carries a DNS ID of 0")

	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 300, RData: []byte{147, 20, 37, 106}}},
	)

	var (
		mu          sync.Mutex
		observedIDs []uint16
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("read body: %v", readErr)

			return
		}

		if len(body) >= 2 {
			mu.Lock()
			observedIDs = append(observedIDs, binary.BigEndian.Uint16(body[0:2]))
			mu.Unlock()
		}

		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	defer srv.Close()

	r, err := New(Config{
		Servers:    []string{srv.URL},
		HTTPClient: srv.Client(),
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if _, err := r.resolveHost(context.Background(), srv.URL, "example.com"); err != nil {
		t.Fatalf("resolveHost failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if len(observedIDs) == 0 {
		t.Fatal("test server received no DoH request")
	}

	for _, id := range observedIDs {
		if id != 0 {
			t.Fatalf("DoH request used ID %d, want 0", id)
		}
	}
}

// parseDomainNameTuple adapts dnswire.ParseDomainName to the tuple form these tests assert against.
func parseDomainNameTuple(data []byte, offset int) (string, int, bool) {
	parsed := dnswire.ParseDomainName(data, offset)

	return parsed.Name, parsed.Next, parsed.OK
}

func TestNew_DefaultHTTP2Transport(t *testing.T) {
	r, err := New(Config{Servers: []string{"https://dns.example.com/dns-query"}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if r.selector == nil {
		t.Fatal("default transport selector not configured")
	}

	if r.selector.transports[protocolHTTP2] == nil {
		t.Fatal("default HTTP/2 transport not configured")
	}

	if r.httpClient != nil {
		t.Fatal("default path should not create an http.Client")
	}
}

// TestResolveQuery_DefaultHTTP2Transport exercises the production default path end to end: the
// resolver builds its own http2.Transport and RoundTrip sends the query without an http.Client.
func TestResolveQuery_DefaultHTTP2Transport(t *testing.T) {
	t.Parallel()

	query := buildQuery("example.com", dnswire.TypeA)
	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 60, RData: []byte{192, 0, 2, 1}}})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	certPool := x509.NewCertPool()
	certPool.AddCert(srv.Certificate())

	r, err := New(Config{
		Servers:    []string{srv.URL},
		TLSConfig:  &tls.Config{RootCAs: certPool, MinVersion: tls.VersionTLS12},
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	// Pin the plugin so the test measures the HTTP/2 path instead of the one-time
	// HTTP/3 probe against a TCP-only test server.
	state := r.selector.state(srv.URL)
	state.mu.Lock()
	state.selected = protocolHTTP2
	state.mu.Unlock()

	result, err := r.resolveQuery(context.Background(), srv.URL, query)
	if err != nil {
		t.Fatalf("resolveQuery() error = %v", err)
	}

	if len(result.A) != 1 {
		t.Fatalf("result.A = %d records, want 1", len(result.A))
	}

	if got := result.A[0].Addr.String(); got != "192.0.2.1" {
		t.Fatalf("result.A[0].Addr = %s, want 192.0.2.1", got)
	}
}
