package sawkins

import (
	"testing"
	"time"
)

// TestReply_FailureFramingIsWellFormed covers F-94: every failure reply must carry a valid ATYP and a
// BND.ADDR that matches that ATYP, even when the request used an unassigned ATYP or a domain target.
func TestReply_FailureFramingIsWellFormed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		req  []byte
	}{
		{"unsupported-cmd-ipv4", []byte{0x05, 0x04, 0x00, 0x01, 0xC0, 0x00, 0x02, 0x01, 0x00, 0x50}},
		{"unassigned-atyp", []byte{0x05, 0x01, 0x00, 0x02, 0xC0, 0x00, 0x02, 0x01, 0x00, 0x50}},
		{"unsupported-cmd-domain", []byte{0x05, 0x04, 0x00, 0x03, 0x0B, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0x00, 0x50}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := startTestServer(t, nil)

			conn := connectToServer(t, ts.port)
			defer conn.Close()

			_ = sendAndReceive(t, conn, []byte{0x05, 0x01, 0x00}, 2)

			if _, err := conn.Write(tc.req); err != nil {
				t.Fatalf("write request: %v", err)
			}

			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

			reply := make([]byte, 64)

			n, err := conn.Read(reply)
			if err != nil {
				t.Fatalf("read reply: %v", err)
			}

			reply = reply[:n]

			if len(reply) < 4 || reply[0] != ProtocolVersion {
				t.Fatalf("reply % X is not a SOCKS5 reply", reply)
			}

			switch reply[3] {
			case AddrTypeIPv4:
				if len(reply) != 10 {
					t.Fatalf("IPv4 reply length = %d, want 10: % X", len(reply), reply)
				}
			case AddrTypeDomain:
				if len(reply) < 7 || reply[4] == 0 {
					t.Fatalf("domain reply has an empty BND.ADDR: % X", reply)
				}
			case AddrTypeIPv6:
				if len(reply) != 22 {
					t.Fatalf("IPv6 reply length = %d, want 22: % X", len(reply), reply)
				}
			default:
				t.Fatalf("reply ATYP 0x%02X is not a defined address type: % X", reply[3], reply)
			}
		})
	}
}
