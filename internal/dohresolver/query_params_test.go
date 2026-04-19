package dohresolver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"sawkins/internal/dnswire"
)

// TestResolveQuery_GETPreservesServerQuery covers F-156: the GET path must merge the configured
// server query parameters instead of replacing them with dns=...
func TestResolveQuery_GETPreservesServerQuery(t *testing.T) {
	t.Parallel()

	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}}})

	var (
		mu       sync.Mutex
		gotToken string
		gotDNS   string
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		gotToken = req.URL.Query().Get("token")
		gotDNS = req.URL.Query().Get("dns")
		mu.Unlock()

		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	t.Cleanup(srv.Close)

	server := srv.URL + "?token=secret"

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
	t.Cleanup(func() { _ = r.Close() })

	if _, err := r.resolveQuery(context.Background(), server, buildQuery("example.com", dnswire.TypeA)); err != nil {
		t.Fatalf("resolveQuery: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if gotToken != "secret" {
		t.Fatalf("token query parameter = %q, want secret", gotToken)
	}

	if gotDNS == "" {
		t.Fatal("dns query parameter is missing")
	}
}
