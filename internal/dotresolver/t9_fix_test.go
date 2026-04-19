package dotresolver

import "testing"

func TestNew_RejectsPort53(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{Servers: []string{"dns.example:53"}}); err == nil {
		t.Fatal("expected an error for an explicit port 53")
	}
}

func TestNew_AllowsAlternatePort(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{Servers: []string{"dns.example:8853"}}); err != nil {
		t.Fatalf("unexpected error for an alternate port: %v", err)
	}
}

func TestTLSConfigFor_PerServerName(t *testing.T) {
	t.Parallel()

	r, err := New(Config{Servers: []string{"one.example", "two.example"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if r.hostName != "" {
		t.Fatalf("hostName = %q, want empty so each server is verified by its own name", r.hostName)
	}

	if got := r.tlsConfigFor(r.servers[0]).ServerName; got != "one.example" {
		t.Errorf("ServerName(one) = %q, want one.example", got)
	}

	if got := r.tlsConfigFor(r.servers[1]).ServerName; got != "two.example" {
		t.Errorf("ServerName(two) = %q, want two.example", got)
	}
}
