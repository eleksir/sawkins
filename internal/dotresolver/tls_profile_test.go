package dotresolver

import "testing"

func TestNew_TLSProfile(t *testing.T) {
	t.Parallel()

	r, err := New(Config{Servers: []string{"127.0.0.1:853"}})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if r.tlsConfig.ClientSessionCache == nil {
		t.Fatal("TLS client session cache is not configured")
	}

	pinned, err := New(Config{Servers: []string{"127.0.0.1:853"}, SPKIPins: []string{"pin"}})
	if err != nil {
		t.Fatalf("New with pins failed: %v", err)
	}

	if !pinned.tlsConfig.InsecureSkipVerify {
		t.Fatal("SPKI pinning should replace PKIX verification")
	}

	if pinned.tlsConfig.VerifyConnection == nil {
		t.Fatal("SPKI pin verifier is not installed")
	}
}
