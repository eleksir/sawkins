package sawkins

import (
	"net"
	"testing"
	"time"

	"sawkins/internal/dnsclient"
)

func TestNewACL(t *testing.T) {
	t.Run("empty rules", func(t *testing.T) {
		acl, err := NewACL(nil, nil, true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if acl == nil {
			t.Fatal("acl is nil")
		}

		if !acl.defAllow {
			t.Error("expected default allow")
		}
	})

	t.Run("invalid CIDR in allow", func(t *testing.T) {
		_, err := NewACL([]string{"invalid"}, nil, true)
		if err == nil {
			t.Error("expected error for invalid CIDR")
		}
	})

	t.Run("invalid CIDR in deny", func(t *testing.T) {
		_, err := NewACL(nil, []string{"invalid"}, true)
		if err == nil {
			t.Error("expected error for invalid CIDR")
		}
	})

	t.Run("valid CIDR parsing", func(t *testing.T) {
		acl, err := NewACL(
			[]string{"192.168.1.0/24", "10.0.0.0/8"},
			[]string{"172.16.0.0/12"},
			false,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if len(acl.allow) != 2 {
			t.Errorf("expected 2 allow rules, got %d", len(acl.allow))
		}

		if len(acl.deny) != 1 {
			t.Errorf("expected 1 deny rule, got %d", len(acl.deny))
		}
	})

	t.Run("empty string filtering", func(t *testing.T) {
		acl, err := NewACL(
			[]string{"", "192.168.1.0/24", "  "},
			nil,
			true,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if len(acl.allow) != 1 {
			t.Errorf("expected 1 allow rule after filtering empty, got %d", len(acl.allow))
		}
	})
}

func TestACLAllow_IPv4(t *testing.T) {
	acl, _ := NewACL(
		[]string{"192.168.1.0/24", "10.0.0.0/8"},
		[]string{"10.1.0.0/16"},
		true,
	)

	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{"exact match in allow", "192.168.1.100", true},
		{"network address in allow", "192.168.1.0", true},
		{"broadcast in allow", "192.168.1.255", true},
		{"outside allow network is denied", "192.168.2.1", false},
		{"outside all networks is denied", "1.2.3.4", false},
		{"deny overrides allow network", "10.1.5.1", false},
		{"outside deny network but inside allow", "10.2.0.1", true},
		{"loopback outside the allow list is denied", "127.0.0.1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := acl.Allow(tt.ip)
			if result != tt.expected {
				t.Errorf("ACL.Allow(%q) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

func TestACLAllow_IPv6(t *testing.T) {
	acl, _ := NewACL(
		[]string{"2001:db8::/32"},
		[]string{"2001:db8:1::/48"},
		true,
	)

	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{"exact match in allow", "2001:db8::1", true},
		{"network in allow", "2001:db8:ffff::1", true},
		{"deny overrides allow", "2001:db8:1::1", false},
		{"outside networks is denied", "2001:db9::1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := acl.Allow(tt.ip)
			if result != tt.expected {
				t.Errorf("ACL.Allow(%q) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

func TestACLAllow_DefaultDeny(t *testing.T) {
	acl, _ := NewACL(
		[]string{"192.168.1.0/24"},
		nil,
		false,
	)

	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{"in allow list", "192.168.1.100", true},
		{"not in allow list", "10.0.0.1", false},
		{"loopback not in list", "127.0.0.1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := acl.Allow(tt.ip)
			if result != tt.expected {
				t.Errorf("ACL.Allow(%q) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

func TestACLAllow_DenyOnly(t *testing.T) {
	acl, _ := NewACL(
		nil,
		[]string{"192.168.1.0/24"},
		true,
	)

	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{"denied IP", "192.168.1.100", false},
		{"not denied", "10.0.0.1", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := acl.Allow(tt.ip)
			if result != tt.expected {
				t.Errorf("ACL.Allow(%q) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

func TestACLAllow_InvalidIP(t *testing.T) {
	acl, _ := NewACL(nil, nil, true)

	if acl.Allow("invalid") != acl.defAllow {
		t.Errorf("expected invalid IP to return default (%v), got %v", acl.defAllow, acl.Allow("invalid"))
	}

	aclDeny, _ := NewACL(nil, nil, false)
	if aclDeny.Allow("invalid") != aclDeny.defAllow {
		t.Errorf("expected invalid IP to return default (%v), got %v", aclDeny.defAllow, aclDeny.Allow("invalid"))
	}
}

func TestACLAllow_MultipleRules(t *testing.T) {
	acl, _ := NewACL(
		[]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		[]string{"10.1.0.0/16", "172.16.1.0/24"},
		true,
	)

	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{"RFC1918 first network", "10.0.0.1", true},
		{"denied in first", "10.1.0.1", false},
		{"RFC1918 second network", "172.16.0.1", true},
		{"denied in second", "172.16.1.1", false},
		{"RFC1918 third network", "192.168.0.1", true},
		{"public IP is denied", "8.8.8.8", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := acl.Allow(tt.ip)
			if result != tt.expected {
				t.Errorf("ACL.Allow(%q) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

func TestACLAllow_CIDR32(t *testing.T) {
	acl, _ := NewACL([]string{"0.0.0.0/0"}, nil, false)

	if !acl.Allow("1.2.3.4") {
		t.Error("expected /0 CIDR to match all IPs")
	}
}

func TestACLAllow_CIDR128(t *testing.T) {
	acl, _ := NewACL([]string{"::/0"}, nil, false)

	if !acl.Allow("::1") {
		t.Error("expected IPv6 ::/0 to match all IPs")
	}
}

func TestACLAllow_DenyOverAllowExplicit(t *testing.T) {
	acl, _ := NewACL(
		[]string{"192.168.1.0/24"},
		[]string{"192.168.1.100/32"},
		true,
	)

	if acl.Allow("192.168.1.100") {
		t.Error("deny rule should override allow rule for same IP")
	}

	if !acl.Allow("192.168.1.50") {
		t.Error("IP in allow but not in deny should be allowed")
	}
}

func TestACL_Integration(t *testing.T) {
	t.Run("whitelist mode", func(t *testing.T) {
		acl, _ := NewACL(
			[]string{"192.168.1.0/24"},
			nil,
			false,
		)

		if !acl.Allow("192.168.1.1") {
			t.Error("whitelisted IP should be allowed")
		}

		if acl.Allow("10.0.0.1") {
			t.Error("non-whitelisted IP should be denied")
		}
	})

	t.Run("blacklist mode", func(t *testing.T) {
		acl, _ := NewACL(
			nil,
			[]string{"192.168.1.100/32"},
			true,
		)

		if acl.Allow("192.168.1.100") {
			t.Error("blacklisted IP should be denied")
		}

		if !acl.Allow("192.168.1.50") {
			t.Error("non-blacklisted IP should be allowed")
		}
	})

	t.Run("allow list is a whitelist regardless of default", func(t *testing.T) {
		acl, _ := NewACL(
			[]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
			nil,
			true,
		)

		privateIPs := []string{
			"10.0.0.1",
			"10.255.255.255",
			"172.16.0.1",
			"172.31.255.255",
			"192.168.0.1",
			"192.168.255.255",
		}

		for _, ip := range privateIPs {
			if !acl.Allow(ip) {
				t.Errorf("private IP %s should be allowed", ip)
			}
		}

		if acl.Allow("8.8.8.8") {
			t.Error("public IP outside the allow list should be denied")
		}
	})

	t.Run("complex ruleset", func(t *testing.T) {
		acl, _ := NewACL(
			[]string{"10.0.0.0/8", "192.168.0.0/16"},
			[]string{"10.1.0.0/16", "192.168.1.0/24"},
			true,
		)

		tests := []struct {
			ip       string
			reason   string
			expected bool
		}{
			{ip: "10.0.0.1", reason: "in 10.0.0.0/8", expected: true},
			{ip: "10.1.5.1", reason: "in deny 10.1.0.0/16", expected: false},
			{ip: "10.2.0.1", reason: "in 10.0.0.0/8, not in deny", expected: true},
			{ip: "192.168.0.1", reason: "in 192.168.0.0/16", expected: true},
			{ip: "192.168.1.1", reason: "in deny 192.168.1.0/24", expected: false},
			{ip: "192.168.2.1", reason: "in 192.168.0.0/16, not in deny", expected: true},
			{ip: "8.8.8.8", reason: "outside every allow rule", expected: false},
		}

		for _, tt := range tests {
			result := acl.Allow(tt.ip)
			if result != tt.expected {
				t.Errorf("ACL.Allow(%q) = %v, want %v (%s)", tt.ip, result, tt.expected, tt.reason)
			}
		}
	})
}

func BenchmarkACLAllow(b *testing.B) {
	acl, _ := NewACL(
		[]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		[]string{"10.1.0.0/16", "192.168.1.0/24"},
		true,
	)

	ips := []string{
		"10.0.0.1",
		"10.1.0.1",
		"172.16.0.1",
		"192.168.0.1",
		"192.168.1.1",
		"8.8.8.8",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, ip := range ips {
			acl.Allow(ip)
		}
	}
}

func TestACL_EmptyRules(t *testing.T) {
	t.Run("no allow, no deny, default allow", func(t *testing.T) {
		acl, _ := NewACL(nil, nil, true)
		if !acl.Allow("1.2.3.4") {
			t.Error("expected default allow to permit all")
		}
	})

	t.Run("no allow, no deny, default deny - denies all", func(t *testing.T) {
		acl, _ := NewACL(nil, nil, false)
		if acl.Allow("1.2.3.4") {
			t.Error("expected default deny to reject an empty ACL")
		}
	})
}

func TestACL_SingleIPMatch(t *testing.T) {
	acl, _ := NewACL(
		[]string{"192.168.1.100/32", "10.0.0.50/32"},
		nil,
		false,
	)

	if !acl.Allow("192.168.1.100") {
		t.Error("/32 IP should match exactly")
	}

	if !acl.Allow("10.0.0.50") {
		t.Error("/32 IP should match exactly")
	}

	if acl.Allow("192.168.1.101") {
		t.Error("/32 IP should not match adjacent IP")
	}
}

func TestACL_WhitespaceHandling(t *testing.T) {
	acl, _ := NewACL(
		[]string{"  192.168.1.0/24  ", "10.0.0.0/8"},
		[]string{"  172.16.0.0/12  "},
		true,
	)

	if len(acl.allow) != 2 {
		t.Errorf("expected 2 allow rules, got %d", len(acl.allow))
	}

	if len(acl.deny) != 1 {
		t.Errorf("expected 1 deny rule, got %d", len(acl.deny))
	}
}

func TestACL_OverlapHandling(t *testing.T) {
	acl, _ := NewACL(
		[]string{"10.0.0.0/8", "10.0.0.0/16"},
		nil,
		true,
	)

	if !acl.Allow("10.1.0.1") {
		t.Error("IP in broader network should be allowed")
	}
}

func TestACL_PartialMatch(t *testing.T) {
	acl, _ := NewACL(
		[]string{"192.168.0.0/16"},
		nil,
		true,
	)

	if !acl.Allow("192.168.1.1") {
		t.Error("IP should match with CIDR notation")
	}
}

func TestACL_AllowIPDirect(t *testing.T) {
	t.Parallel()

	acl, err := NewACL([]string{"10.0.0.0/8"}, nil, false)
	if err != nil {
		t.Fatalf("NewACL() error = %v", err)
	}

	if !acl.AllowIP(net.ParseIP("10.1.2.3")) {
		t.Error("AllowIP(10.1.2.3) = false, want true")
	}

	if acl.AllowIP(net.ParseIP("192.168.0.1")) {
		t.Error("AllowIP(192.168.0.1) = true, want false")
	}

	if acl.AllowIP(nil) {
		t.Error("AllowIP(nil) = true, want the default policy (false)")
	}
}

// TestACL_DefaultDenyNoRules reproduces F-127(a): with no rules the decision ignored acl_default,
// so a default-deny configuration admitted every peer.
func TestACL_DefaultDenyNoRules(t *testing.T) {
	acl, err := NewACL(nil, nil, false)
	if err != nil {
		t.Fatalf("NewACL() error = %v", err)
	}

	if acl.AllowIP(net.ParseIP("8.8.8.8")) {
		t.Error("AllowIP(8.8.8.8) = true with no rules and default-deny, want false")
	}
}

// TestACL_AllowListIsWhitelist reproduces F-127(b): an allow list was treated as an advisory list
// when acl_default was allow, so the README "Allow local networks" example admitted every IP.
func TestACL_AllowListIsWhitelist(t *testing.T) {
	acl, err := NewACL([]string{"192.168.0.0/16", "10.0.0.0/8"}, nil, true)
	if err != nil {
		t.Fatalf("NewACL() error = %v", err)
	}

	if !acl.AllowIP(net.ParseIP("192.168.1.1")) {
		t.Error("AllowIP(192.168.1.1) = false, want true")
	}

	if acl.AllowIP(net.ParseIP("8.8.8.8")) {
		t.Error("AllowIP(8.8.8.8) = true outside the allow list, want false")
	}
}

// TestNewServer_EmptyACLDefaultAllows pins the documented default: an unset acl_default behaves as
// "allow", so a hand-built Config with no rules still admits connections.
func TestNewServer_EmptyACLDefaultAllows(t *testing.T) {
	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}
	defer resolver.Close()

	server, err := NewServer(&Config{Listen: "127.0.0.1"}, resolver)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	if !server.acl.Load().AllowIP(net.ParseIP("8.8.8.8")) {
		t.Error("empty acl_default must behave as allow")
	}
}
