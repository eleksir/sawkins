package dnswire

import (
	"errors"
	"testing"
)

// TestParseDNSResponseFull_AliasExclusivity covers R2181-003 / V-DNS-CNAME-2: a name with a CNAME and
// any other non-DNSSEC data (or more than one CNAME) is malformed and must be rejected.
func TestParseDNSResponseFull_AliasExclusivity(t *testing.T) {
	t.Parallel()

	target := BuildName("target.example")
	if target == nil {
		t.Fatal("BuildName(target.example) = nil")
	}

	// RRSIG RDATA: 18 fixed octets, root signer name, one signature octet.
	rrsig := append(make([]byte, 18), 0x00, 0xAA)

	rr := func(name string, typ uint16, rdata []byte) RR {
		return RR{Name: name, RType: typ, RClass: ClassIN, TTL: 300, RData: rdata}
	}

	cases := []struct {
		name    string
		answers []RR
		wantErr bool
	}{
		{
			name: "CNAME then A at the same owner",
			answers: []RR{
				rr("www.example", TypeCNAME, target),
				rr("www.example", TypeA, []byte{192, 0, 2, 1}),
			},
			wantErr: true,
		},
		{
			name: "A then CNAME at the same owner",
			answers: []RR{
				rr("www.example", TypeA, []byte{192, 0, 2, 1}),
				rr("www.example", TypeCNAME, target),
			},
			wantErr: true,
		},
		{
			name: "two CNAMEs at the same owner",
			answers: []RR{
				rr("www.example", TypeCNAME, target),
				rr("www.example", TypeCNAME, BuildName("other.example")),
			},
			wantErr: true,
		},
		{
			name: "owner case differs",
			answers: []RR{
				rr("WWW.Example", TypeCNAME, target),
				rr("www.example", TypeA, []byte{192, 0, 2, 1}),
			},
			wantErr: true,
		},
		{
			name: "CNAME and RRSIG at the same owner",
			answers: []RR{
				rr("www.example", TypeCNAME, target),
				rr("www.example", TypeRRSIG, rrsig),
			},
			wantErr: false,
		},
		{
			name: "CNAME and the target address at different owners",
			answers: []RR{
				rr("www.example", TypeCNAME, target),
				rr("target.example", TypeA, []byte{192, 0, 2, 1}),
			},
			wantErr: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			msg := BuildPacket(1, FlagQR, nil, tc.answers)

			_, err := ParseDNSResponseFull(msg)

			if tc.wantErr {
				if !errors.Is(err, ErrAliasExclusive) {
					t.Fatalf("ParseDNSResponseFull() error = %v, want ErrAliasExclusive", err)
				}
			} else if err != nil {
				t.Fatalf("ParseDNSResponseFull() error = %v, want nil", err)
			}
		})
	}
}
