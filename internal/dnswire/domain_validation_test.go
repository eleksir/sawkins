package dnswire

import (
	"testing"
)

func TestValidateDomainName_Empty(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Empty domain name is valid")

	err := ValidateDomainName("")
	if err != nil {
		t.Errorf("expected no error for empty name, got %v", err)
	}
}

func TestValidateDomainName_Simple(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Simple domain name")

	err := ValidateDomainName("example.com")
	if err != nil {
		t.Errorf("expected no error for 'example.com', got %v", err)
	}
}

func TestValidateDomainName_SingleLabel(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Single label domain name")

	err := ValidateDomainName("localhost")
	if err != nil {
		t.Errorf("expected no error for 'localhost', got %v", err)
	}
}

func TestValidateDomainName_MultipleLabels(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Multiple labels")

	err := ValidateDomainName("www.example.com")
	if err != nil {
		t.Errorf("expected no error for 'www.example.com', got %v", err)
	}
}

func TestValidateDomainName_LabelTooLong(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Label exceeds 63 octets")

	longLabel := ""
	for i := 0; i < 64; i++ {
		longLabel += "a"
	}

	err := ValidateDomainName(longLabel + ".com")
	if err == nil {
		t.Fatal("expected error for label too long")
	}
}

func TestValidateDomainName_NameTooLong(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Total name exceeds 255 bytes")

	longName := ""
	for i := 0; i < 50; i++ {
		longName += "abcdefghijklmnopqrstuvwxyz."
	}

	err := ValidateDomainName(longName)
	if err == nil {
		t.Fatal("expected error for name too long")
	}
}

func TestValidateDomainName_MaxLabelLength(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Label at maximum length (63 octets)")

	maxLabel := ""
	for i := 0; i < 63; i++ {
		maxLabel += "a"
	}

	err := ValidateDomainName(maxLabel + ".com")
	if err != nil {
		t.Errorf("expected no error for max label length, got %v", err)
	}
}

func TestValidateDomainName_TrailingDot(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Trailing dot handling")

	err := ValidateDomainName("example.com.")
	if err != nil {
		t.Errorf("expected no error for trailing dot, got %v", err)
	}
}

func TestValidateDomainName_Root(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Root domain")

	err := ValidateDomainName(".")
	if err != nil {
		t.Errorf("expected no error for root domain, got %v", err)
	}
}

func TestValidateNameLength_Empty(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Empty name length")

	length, err := ValidateNameLength("")
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}

	if length != 0 {
		t.Errorf("expected length 0, got %d", length)
	}
}

func TestValidateNameLength_Simple(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Simple name length calculation")

	length, err := ValidateNameLength("example.com")
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}

	expected := 7 + 1 + 3 + 1 // "example" + prefix + "com" + prefix
	if length != expected {
		t.Errorf("expected length %d, got %d", expected, length)
	}
}

func TestValidateNameLength_SingleLabel(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Single label length")

	length, err := ValidateNameLength("localhost")
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}

	expected := 9 + 1 // "localhost" + prefix
	if length != expected {
		t.Errorf("expected length %d, got %d", expected, length)
	}
}

func TestValidateNameLength_MultipleLabels(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Multiple labels length")

	length, err := ValidateNameLength("www.example.com")
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}

	expected := 3 + 1 + 7 + 1 + 3 + 1 // "www" + prefix + "example" + prefix + "com" + prefix
	if length != expected {
		t.Errorf("expected length %d, got %d", expected, length)
	}
}

func TestSplitDomainName(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Domain name splitting")

	tests := []struct {
		name string
		want []string
	}{
		{"", []string{""}},
		{"example.com", []string{"example", "com"}},
		{"www.example.com", []string{"www", "example", "com"}},
		{"localhost", []string{"localhost"}},
	}

	for _, tt := range tests {
		got := splitDomainName(tt.name)
		if len(got) != len(tt.want) {
			t.Errorf("splitDomainName(%q) returned %d labels, want %d", tt.name, len(got), len(tt.want))
			continue
		}
		for i, label := range got {
			if label != tt.want[i] {
				t.Errorf("splitDomainName(%q)[%d] = %q, want %q", tt.name, i, label, tt.want[i])
			}
		}
	}
}

func TestMaxLabelLength_Constant(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: MaxLabelLength constant")

	if MaxLabelLength != 63 {
		t.Errorf("MaxLabelLength = %d, want 63", MaxLabelLength)
	}
}

func TestMaxNameLength_Constant(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: MaxNameLength constant")

	if MaxNameLength != 255 {
		t.Errorf("MaxNameLength = %d, want 255", MaxNameLength)
	}
}

func TestParseValidationEnabled(t *testing.T) {
	t.Log("RFC 1035: ParseValidationEnabled flag")

	if !ParseValidationEnabled {
		t.Error("ParseValidationEnabled should be true by default")
	}
}
