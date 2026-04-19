package doqresolver

import (
	"crypto/tls"
	"testing"
)

// TestNew_InjectedTLSConfigUsesHostName covers F-162: when a TLSConfig is injected, the DoQ
// constructor must fill ServerName from Config.HostName exactly as the DoT constructor does.
func TestNew_InjectedTLSConfigUsesHostName(t *testing.T) {
	t.Parallel()

	r, err := New(Config{
		Servers:   []string{"127.0.0.1:853"},
		HostName:  "dns.example",
		TLSConfig: &tls.Config{},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	if got := r.tlsConfig.ServerName; got != "dns.example" {
		t.Fatalf("ServerName = %q, want dns.example", got)
	}
}

// TestNew_InjectedTLSConfigKeepsExplicitServerName proves an explicit ServerName still wins.
func TestNew_InjectedTLSConfigKeepsExplicitServerName(t *testing.T) {
	t.Parallel()

	r, err := New(Config{
		Servers:   []string{"127.0.0.1:853"},
		HostName:  "dns.example",
		TLSConfig: &tls.Config{ServerName: "explicit.example"},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	if got := r.tlsConfig.ServerName; got != "explicit.example" {
		t.Fatalf("ServerName = %q, want explicit.example", got)
	}
}
