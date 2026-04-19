package dnswire

import (
	"strings"
	"testing"
)

// TestBuildQuery_RejectsInvalidNames covers F-62: a name that cannot be encoded must fail the query,
// not emit a packet with no QNAME or a name over 255 octets.
func TestBuildQuery_RejectsInvalidNames(t *testing.T) {
	t.Parallel()

	longLabel := strings.Repeat("a", 64)
	label63 := strings.Repeat("a", 63)
	overlong := strings.Join([]string{label63, label63, label63, label63}, ".")

	cases := map[string]string{
		"label over 63 octets": longLabel + ".example",
		"name over 255 octets": overlong,
		"empty inner label":    "a..b",
	}

	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if query := BuildQuery(value, TypeA); query != nil {
				t.Fatalf("BuildQuery(%d-byte name) = %d bytes, want nil", len(value), len(query))
			}
		})
	}
}

// TestBuildPacket_RejectsInvalidName keeps the record builder from emitting an empty owner name.
func TestBuildPacket_RejectsInvalidName(t *testing.T) {
	t.Parallel()

	name := strings.Repeat("a", 64) + ".example"

	packet := BuildPacket(1, 0, []Question{{Name: name, QType: TypeA, QClass: ClassIN}}, nil)
	if packet != nil {
		t.Fatalf("BuildPacket() = %d bytes, want nil", len(packet))
	}
}
