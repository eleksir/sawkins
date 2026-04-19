package doqresolver

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"sawkins/internal/dnswire"
	"sawkins/internal/resolver"
)

func TestBuildDNSQuery(t *testing.T) {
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

func TestParseDNSResponse_MultipleA(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.3: Multiple A Records")

	rs := []dnswire.RR{
		{Name: "example.com", RType: 1, RClass: 1, TTL: 300, RData: []byte{147, 20, 37, 106}},
		{Name: "example.com", RType: 1, RClass: 1, TTL: 300, RData: []byte{147, 20, 37, 107}},
		{Name: "example.com", RType: 1, RClass: 1, TTL: 300, RData: []byte{147, 20, 37, 108}},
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

func TestHealth(t *testing.T) {
	t.Skip("DoQ health check requires network - skipping in tests")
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

func TestBuildQueryUsesFixedID(t *testing.T) {
	t.Log("RFC 9250 Section 4.2.1: the DNS Message ID MUST be set to 0")

	query := buildQuery("example.com", dnswire.TypeA)

	if got := binary.BigEndian.Uint16(query[0:2]); got != 0 {
		t.Fatalf("ID = %d, want 0", got)
	}
}

func TestParseFramedDNSResponse(t *testing.T) {
	t.Log("RFC 9250 Section 4.2: DoQ messages are a 2-octet length field followed by the content")

	packet := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 300, RData: []byte{147, 20, 37, 106}}},
	)

	framed, err := dnswire.EncodeLengthPrefixed(packet)
	if err != nil {
		t.Fatalf("EncodeLengthPrefixed failed: %v", err)
	}

	result, err := parseFramedDNSResponse(packet, framed)
	if err != nil {
		t.Fatalf("parseFramedDNSResponse failed: %v", err)
	}

	if len(result.A) != 1 {
		t.Fatalf("expected 1 A record, got %d", len(result.A))
	}
}

func TestParseFramedDNSResponse_RejectsUnframed(t *testing.T) {
	packet := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		nil,
	)

	if _, err := parseFramedDNSResponse(packet, packet); err == nil {
		t.Fatal("expected an unframed message to be rejected")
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
