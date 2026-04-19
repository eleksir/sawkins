package dohresolver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sawkins/internal/dnswire"
)

func TestResolveQuery_AgeReducesTTL(t *testing.T) {
	t.Parallel()

	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}}},
	)

	tests := []struct {
		name    string
		age     string
		wantTTL time.Duration
	}{
		{name: "no age", age: "", wantTTL: 300 * time.Second},
		{name: "age 120", age: "120", wantTTL: 180 * time.Second},
		{name: "age exceeds ttl", age: "400", wantTTL: 0},
		{name: "invalid age", age: "nope", wantTTL: 300 * time.Second},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/dns-message")

				if tc.age != "" {
					w.Header().Set("Age", tc.age)
				}

				_, _ = w.Write(response)
			}))
			t.Cleanup(srv.Close)

			r, err := New(Config{
				Servers:    []string{srv.URL},
				HTTPClient: srv.Client(),
				Timeout:    time.Second,
				MaxRetries: 1,
			})
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}

			result, err := r.resolveQuery(context.Background(), srv.URL, buildQuery("example.com", dnswire.TypeA))
			if err != nil {
				t.Fatalf("resolveQuery() error = %v", err)
			}

			if len(result.A) != 1 {
				t.Fatalf("A records = %d, want 1", len(result.A))
			}

			if result.A[0].TTL != tc.wantTTL {
				t.Fatalf("TTL = %v, want %v", result.A[0].TTL, tc.wantTTL)
			}
		})
	}
}
