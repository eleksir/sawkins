package dohresolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sawkins/internal/dnswire"
	"sawkins/internal/dohtransport11"
	"sawkins/internal/dohtransport2"
)

// BenchmarkResolveQuery_POST measures one complete DoH exchange (POST) against a local TLS
// server: request construction, http.Client.Do, bounded body read, response validation,
// DNS parsing, and TTL age adjustment.
func BenchmarkResolveQuery_POST(b *testing.B) {
	r, server, query := newBenchResolver(b, false)

	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		if _, err := r.resolveQuery(context.Background(), server, query); err != nil {
			b.Fatalf("resolveQuery: %v", err)
		}
	}
}

// BenchmarkResolveQuery_GET measures the same exchange with the GETPreferred request shape,
// which additionally exercises base64url encoding and the per-query DoH host extraction.
func BenchmarkResolveQuery_GET(b *testing.B) {
	r, server, query := newBenchResolver(b, true)

	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		if _, err := r.resolveQuery(context.Background(), server, query); err != nil {
			b.Fatalf("resolveQuery: %v", err)
		}
	}
}

// BenchmarkResolve measures the full resolver entry point: two parallel queries (A and AAAA),
// channel handoff, duplicate-address suppression, and CNAME merging.
func BenchmarkResolve(b *testing.B) {
	r, _, _ := newBenchResolver(b, false)

	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		if _, err := r.Resolve(ctx, "example.com"); err != nil {
			b.Fatalf("Resolve: %v", err)
		}
	}
}

// BenchmarkResolveHost isolates the merge/dedup stage from the HTTP exchange by answering both
// queries with the same A record set.
func BenchmarkResolveHost(b *testing.B) {
	r, server, _ := newBenchResolver(b, false)

	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		if _, err := r.resolveHost(ctx, server, "example.com"); err != nil {
			b.Fatalf("resolveHost: %v", err)
		}
	}
}

// newBenchResolver starts a local DoH server that answers the A and AAAA queries for
// example.com and returns a resolver wired to it plus the A query bytes.
func newBenchResolver(b *testing.B, getPreferred bool) (*Resolver, string, []byte) {
	b.Helper()

	queryA := buildQuery("example.com", dnswire.TypeA)
	queryAAAA := buildQuery("example.com", dnswire.TypeAAAA)

	responseA := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{
			{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}},
			{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 2}},
		},
	)

	responseAAAA := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeAAAA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{
			{Name: "example.com", RType: dnswire.TypeAAAA, RClass: dnswire.ClassIN, TTL: 300, RData: bytes.Repeat([]byte{0x20, 0x01, 0x0d, 0xb8}, 4)},
		},
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body []byte

		if req.Method == http.MethodPost {
			read, err := io.ReadAll(req.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)

				return
			}

			body = read
		}

		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Age", "0")

		if bytes.Equal(body, queryAAAA) {
			_, _ = w.Write(responseAAAA)

			return
		}

		_, _ = w.Write(responseA)
	})

	srv := httptest.NewTLSServer(handler)
	b.Cleanup(srv.Close)

	// Mirror the production default client shape: a per-client Timeout is set by New when no
	// client is injected, and it adds a per-request cancellation timer.
	client := srv.Client()
	client.Timeout = 5 * time.Second

	r, err := New(Config{
		Servers:      []string{srv.URL},
		HTTPClient:   client,
		Timeout:      5 * time.Second,
		MaxRetries:   1,
		GETPreferred: getPreferred,
	})
	if err != nil {
		b.Fatalf("New: %v", err)
	}

	b.Cleanup(func() { _ = r.Close() })

	return r, srv.URL, queryA
}

// BenchmarkResolveQuery_POST_HTTP2 measures the default http2.Transport path against an HTTP/2
// server. BenchmarkResolveQuery_POST measures the injected http.Client path.
func BenchmarkResolveQuery_POST_HTTP2(b *testing.B) {
	r, server, query := newHTTP2BenchResolver(b)

	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		if _, err := r.resolveQuery(context.Background(), server, query); err != nil {
			b.Fatalf("resolveQuery: %v", err)
		}
	}
}

// BenchmarkResolveQuery_POST_HTTP11 measures the fasthttp HTTP/1.1 plugin against a local
// HTTP/1.1 server.
func BenchmarkResolveQuery_POST_HTTP11(b *testing.B) {
	r, server, query := newHTTP11BenchResolver(b)

	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		if _, err := r.resolveQuery(context.Background(), server, query); err != nil {
			b.Fatalf("resolveQuery: %v", err)
		}
	}
}

// newHTTP2BenchResolver builds a resolver on the default HTTP/2 plugin, trusting the
// self-signed certificate of an HTTP/2 httptest server.
func newHTTP2BenchResolver(b *testing.B) (*Resolver, string, []byte) {
	b.Helper()

	query := buildQuery("example.com", dnswire.TypeA)
	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{
			{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 60, RData: []byte{192, 0, 2, 1}},
		})

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(response)
	})

	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	b.Cleanup(srv.Close)

	certPool := x509.NewCertPool()
	certPool.AddCert(srv.Certificate())

	r := &Resolver{
		selector: newSelector(
			nil,
			dohtransport2.New(dohtransport2.Options{TLSConfig: &tls.Config{RootCAs: certPool}}),
			nil,
		),
		servers:      []string{srv.URL},
		timeout:      5 * time.Second,
		maxRetries:   1,
		probeTimeout: 5 * time.Second,
	}

	state := r.selector.state(srv.URL)
	state.mu.Lock()
	state.selected = protocolHTTP2
	state.mu.Unlock()

	return r, srv.URL, query
}

// newHTTP11BenchResolver builds a resolver on the HTTP/1.1 plugin against a local TLS server.
func newHTTP11BenchResolver(b *testing.B) (*Resolver, string, []byte) {
	b.Helper()

	query := buildQuery("example.com", dnswire.TypeA)
	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{
			{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 60, RData: []byte{192, 0, 2, 1}},
		})

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(response)
	})

	srv := httptest.NewTLSServer(handler)
	b.Cleanup(srv.Close)

	certPool := x509.NewCertPool()
	certPool.AddCert(srv.Certificate())

	r := &Resolver{
		selector: newSelector(
			nil,
			nil,
			dohtransport11.New(dohtransport11.Options{TLSConfig: &tls.Config{RootCAs: certPool}}),
		),
		servers:      []string{srv.URL},
		timeout:      5 * time.Second,
		maxRetries:   1,
		probeTimeout: 5 * time.Second,
	}

	state := r.selector.state(srv.URL)
	state.mu.Lock()
	state.selected = protocolHTTP11
	state.mu.Unlock()

	return r, srv.URL, query
}

// nxDomainWithSOA builds an NXDOMAIN response with one SOA record in the authority section.
func nxDomainWithSOA(id uint16, soaTTL, minimum uint32) []byte {
	header := []byte{
		byte(id >> 8), byte(id), // ID.
		0x81, 0x83, // QR|RD|RA, RCODE 3.
		0x00, 0x00, // QDCOUNT.
		0x00, 0x00, // ANCOUNT.
		0x00, 0x01, // NSCOUNT.
		0x00, 0x00, // ARCOUNT.
	}

	rdata := []byte{
		0x00,                   // MNAME: root.
		0x00,                   // RNAME: root.
		0x00, 0x00, 0x00, 0x01, // SERIAL.
		0x00, 0x00, 0x00, 0x02, // REFRESH.
		0x00, 0x00, 0x00, 0x03, // RETRY.
		0x00, 0x00, 0x00, 0x04, // EXPIRE.
		byte(minimum >> 24), byte(minimum >> 16), byte(minimum >> 8), byte(minimum), // MINIMUM.
	}

	rr := []byte{
		0x00,       // NAME: root.
		0x00, 0x06, // TYPE: SOA.
		0x00, 0x01, // CLASS: IN.
		byte(soaTTL >> 24), byte(soaTTL >> 16), byte(soaTTL >> 8), byte(soaTTL), // TTL.
		0x00, byte(len(rdata)), // RDLENGTH.
	}

	rr = append(rr, rdata...)

	return append(header, rr...)
}

// BenchmarkParseDNSResponse_NXDOMAIN measures the negative-response path. parseDNSResponse
// parses the message with ParseDNSResponseFull and then calls NegativeTTL, which parses the whole
// message a second time.
func BenchmarkParseDNSResponse_NXDOMAIN(b *testing.B) {
	packet := nxDomainWithSOA(0, 300, 60)

	b.ReportAllocs()

	for b.Loop() {
		_, _ = parseDNSResponse(packet)
	}
}

// noDataWithSOA builds a NODATA response: rcode 0, no answer records, one SOA in the authority
// section. It exercises the len(result.A)==0 && len(result.AAAA)==0 branch of parseDNSResponse.
func noDataWithSOA(id uint16, soaTTL, minimum uint32) []byte {
	header := []byte{
		byte(id >> 8), byte(id),
		0x80, 0x00, // QR=1, rcode=0.
		0x00, 0x00, // QDCOUNT=0.
		0x00, 0x00, // ANCOUNT=0.
		0x00, 0x01, // NSCOUNT=1.
		0x00, 0x00, // ARCOUNT=0.
	}

	rdata := []byte{
		0x00,                   // MNAME: root.
		0x00,                   // RNAME: root.
		0x00, 0x00, 0x00, 0x01, // SERIAL.
		0x00, 0x00, 0x00, 0x02, // REFRESH.
		0x00, 0x00, 0x00, 0x03, // RETRY.
		0x00, 0x00, 0x00, 0x04, // EXPIRE.
		byte(minimum >> 24), byte(minimum >> 16), byte(minimum >> 8), byte(minimum), // MINIMUM.
	}

	rr := []byte{
		0x00,       // NAME: root.
		0x00, 0x06, // TYPE: SOA.
		0x00, 0x01, // CLASS: IN.
		byte(soaTTL >> 24), byte(soaTTL >> 16), byte(soaTTL >> 8), byte(soaTTL), // TTL.
		0x00, byte(len(rdata)), // RDLENGTH.
	}

	return append(append(header, rr...), rdata...)
}

// BenchmarkParseDNSResponse_NODATA measures the NODATA path. Before the fix, parseDNSResponse
// called ParseDNSResponseFull and then NegativeTTL, which parsed the message a second time.
func BenchmarkParseDNSResponse_NODATA(b *testing.B) {
	packet := noDataWithSOA(0, 300, 60)

	b.ReportAllocs()

	for b.Loop() {
		_, _ = parseDNSResponse(packet)
	}
}

// BenchmarkValidateResponse measures the standalone validation cost. resolveQuery calls it before
// parseDNSResponse, so a successful response parses its first question twice: once here and once
// inside ParseDNSResponseFull (which skips the question section).
func BenchmarkValidateResponse(b *testing.B) {
	query := buildQuery("example.com", dnswire.TypeA)
	packet := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 60, RData: []byte{192, 0, 2, 1}}})

	b.ReportAllocs()

	for b.Loop() {
		_ = dnswire.ValidateResponse(query, packet)
	}
}
