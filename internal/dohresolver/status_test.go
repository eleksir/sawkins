package dohresolver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sawkins/internal/dnswire"
)

func TestResolveQuery_AcceptsAny2xx(t *testing.T) {
	t.Parallel()

	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		[]dnswire.RR{{Name: "example.com", RType: dnswire.TypeA, RClass: dnswire.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}}},
	)

	for _, status := range []int{http.StatusOK, http.StatusCreated, http.StatusAccepted} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/dns-message")
				w.WriteHeader(status)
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
				t.Fatalf("resolveQuery() error = %v, want nil", err)
			}

			if len(result.A) != 1 {
				t.Fatalf("A records = %d, want 1", len(result.A))
			}
		})
	}
}

func TestResolveQuery_RejectsNon2xx(t *testing.T) {
	t.Parallel()

	response := dnswire.BuildPacket(0, dnswire.FlagQR,
		[]dnswire.Question{{Name: "example.com", QType: dnswire.TypeA, QClass: dnswire.ClassIN}},
		nil,
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusInternalServerError)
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

	if _, err := r.resolveQuery(context.Background(), srv.URL, buildQuery("example.com", dnswire.TypeA)); err == nil {
		t.Fatal("resolveQuery() error = nil, want a non-2xx error")
	}
}

func TestResolveQuery_RejectsOversizeBody(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(make([]byte, maxDNSMessageSize+1))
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

	if _, err := r.resolveQuery(context.Background(), srv.URL, buildQuery("example.com", dnswire.TypeA)); err == nil {
		t.Fatal("resolveQuery() error = nil, want an oversize-body error")
	}
}
