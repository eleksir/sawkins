package dohresolver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"sawkins/internal/dnswire"
)

func TestNew_RejectsNonHTTPS(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		server  string
		wantErr bool
	}{
		{name: "https", server: "https://dns.example/dns-query"},
		{name: "uppercase https", server: "HTTPS://dns.example/dns-query"},
		{name: "http", server: "http://dns.example/dns-query", wantErr: true},
		{name: "no scheme", server: "dns.example/dns-query", wantErr: true},
		{name: "missing host", server: "https:///dns-query", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := New(Config{Servers: []string{tc.server}})
			if tc.wantErr && err == nil {
				t.Fatalf("New(%q) error = nil, want an error", tc.server)
			}

			if !tc.wantErr && err != nil {
				t.Fatalf("New(%q) error = %v, want nil", tc.server, err)
			}
		})
	}
}

// TestResolveQuery_GETHostHeader is the F-72 regression at the wire level: a validated DoH URL
// that carries a query and a fragment still sends the URL host in the Host header, never the query
// text (RFC 8484 Section 4.1).
func TestResolveQuery_GETHostHeader(t *testing.T) {
	t.Parallel()

	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}}},
	)

	var (
		mu      sync.Mutex
		gotHost string
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		gotHost = req.Host
		mu.Unlock()

		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	t.Cleanup(srv.Close)

	server := srv.URL + "?x=1#frag"

	r, err := New(Config{
		Servers:      []string{server},
		HTTPClient:   srv.Client(),
		Timeout:      time.Second,
		MaxRetries:   1,
		GETPreferred: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := r.resolveQuery(context.Background(), server, buildQuery("example.com", dnswire.TypeA)); err != nil {
		t.Fatalf("resolveQuery: %v", err)
	}

	want := strings.TrimPrefix(srv.URL, "https://")

	mu.Lock()
	defer mu.Unlock()

	if gotHost != want {
		t.Fatalf("Host header = %q, want %q", gotHost, want)
	}
}
