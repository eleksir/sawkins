package dohresolver

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// TestHealth_GetCarriesDNSQuery reproduces F-132: Health sent a DoH GET without the RFC 8484
// Section 4.1 `dns` parameter, so no DoH server could answer the probe.
func TestHealth_GetCarriesDNSQuery(t *testing.T) {
	var (
		mu     sync.Mutex
		gotURL *url.URL
	)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotURL = r.URL
		mu.Unlock()

		encoded := r.URL.Query().Get("dns")
		if encoded == "" {
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		query, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(query) < 12 {
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(query)
	}))
	defer server.Close()

	r, err := New(Config{
		Servers:    []string{server.URL + "/dns-query"},
		Timeout:    time.Second,
		MaxRetries: 1,
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if err := r.Health(context.Background()); err != nil {
		t.Fatalf("Health() error = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if gotURL == nil {
		t.Fatal("Health() sent no request")
	}

	if gotURL.Query().Get("dns") == "" {
		t.Errorf("Health() GET %q carried no dns parameter", gotURL)
	}
}
