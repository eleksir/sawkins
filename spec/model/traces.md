# Normative traces

A trace is normative when it has concrete values and a stated expected outcome. Traces cite
requirement IDs; they do not create new rules.

## SOCKS5

### T-S5-CONNECT — no-auth CONNECT

```text
C -> S: 05 01 00                         # VER=5, NMETHODS=1, METHOD=no-auth
S -> C: 05 00                            # VER=5, METHOD=no-auth
C -> S: 05 01 00 03 0B "example.com" 00 50
S -> C: 05 00 00 01 C0 00 02 0A 1F 90    # success, BND=192.0.2.10:8080
C <-> S: relayed TCP bytes
```

Invariants: the reply VER is 5; RSV is 0; BND is the server-assigned target endpoint; a non-zero REP
closes the control connection within 10 s. Cites S5-001..S5-005, S5-012..S5-017, S5-019..S5-023.

### T-S5-AUTH — username/password CONNECT

```text
C -> S: 05 02 00 02
S -> C: 05 02
C -> S: 01 05 "alice" 06 "secret"
S -> C: 01 00
C -> S: 05 01 00 01 C0 00 02 01 00 50
S -> C: 05 00 00 01 C0 00 02 0A 1F 90
```

Failure variant: `S -> C: 01 01` followed by immediate close. Cites S5-004, S5-010, SA-001..SA-006.

### T-S5-BIND — two-reply BIND

```text
C -> S: 05 02 00 01 00 00 00 00 00 00
S -> C: 05 00 00 01 7F 00 00 01 1F 90    # listen endpoint 127.0.0.1:8080
C: notifies the application peer out of band
peer -> S: TCP connect
S -> C: 05 00 00 01 C0 00 02 05 01 BB    # connecting host 192.0.2.5:443
```

Cites S5-024.

### T-S5-UDP — UDP ASSOCIATE relay

```text
C -> S: 05 03 00 01 00 00 00 00 00 00
S -> C: 05 00 00 01 7F 00 00 01 00 35    # relay 127.0.0.1:53
C -> S: 00 00 00 01 C0 00 02 01 00 35 04 D2
S -> remote: 04 D2
remote -> S: 04 D3
S -> C: 00 00 00 01 C0 00 02 01 00 35 04 D3
C: closes the TCP control connection
S: terminates the association; later datagrams are dropped
```

Cites S5-025..S5-032.

## DNS

### T-DNS-UDP-TCP — truncation fallback

```text
C -> S: UDP query, ID=0x1234, QNAME=big.example, QTYPE=TXT
S -> C: UDP response, TC=1, answer truncated at 512 octets
C -> S: TCP query, ID=0x1235, same question
S -> C: TCP response, full RRSet
```

Invariants: the TC bit means retry over TCP; the TCP response uses the same transport and connection.
Cites R1035-019, R2181-004, R7766-001..R7766-005.

### T-DNS-TCP-PIPELINE — out-of-order responses

```text
C -> S: TCP 00 1D <query ID=0x1234 QNAME=a.example A>
C -> S: TCP 00 1D <query ID=0x1235 QNAME=b.example A>
S -> C: TCP 00 1D <response ID=0x1235 ...>
S -> C: TCP 00 1D <response ID=0x1234 ...>
```

Invariants: both responses match by ID and question tuple; the client does not reuse an in-flight ID.
Cites R7766-007..R7766-011.

### T-DOT — DoT session

```text
C -> S: TCP connect to 853
C -> S: TLS ClientHello
S -> C: TLS ServerHello ... Finished
C -> S: TLS application data: 00 1D <query>
S -> C: TLS application data: 00 1D <response>
C -> S: TLS application data: 00 1D <second query> (pipelined)
S -> C: TLS close_notify when closing
```

Invariants: no cleartext DNS on 853; every message has the two-octet length field; responses match by
ID and question tuple. Cites R7858-001..R7858-015.

### T-DOH — DoH exchange

```text
C -> S: GET /dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB
         Accept: application/dns-message
S -> C: 200 OK, Content-Type: application/dns-message, Age: 250
         <DNS response, TTL 600>
client: caches the response for 350 s
```

POST variant: body is the raw DNS message; `Content-Type: application/dns-message`. An HTTP 500 is
not a DNS reply. Cites R8484-001..R8484-013.

### T-DOQ — DoQ transaction

```text
C -> S: QUIC handshake, ALPN=doq
C -> S: stream 0: 00 1D <query, ID=0> + STREAM FIN
S -> C: stream 0: 00 1D <response, ID=0> + STREAM FIN
C -> S: stream 4: 00 1D <second query, ID=0> + STREAM FIN
```

Invariants: one client-initiated bidirectional stream per query; Message ID is 0; a failed connection
abandons in-progress transactions. Cites R9250-001..R9250-019.

## HTTP encrypted proxy

### T-H2-CONNECT — HTTP/2 plain CONNECT

```text
C -> S: HTTP/2 preface + SETTINGS
C -> S: HEADERS stream 1
        :method = CONNECT
        :authority = example.com:443
        END_HEADERS
S -> target: TCP connect example.com:443
S -> C: HEADERS stream 1
        :status = 200
        END_HEADERS
C -> S: DATA stream 1 "GET / HTTP/1.1" CRLF CRLF
S -> target: same bytes
target -> S: response bytes
S -> C: DATA stream 1 response bytes
C -> S: DATA stream 1, END_STREAM (empty)
S -> target: FIN
target -> S: FIN
S -> C: DATA stream 1, END_STREAM (empty)
```

Invariants: plain CONNECT omits `:scheme` and `:path`; only DATA and stream management frames
appear on the connected stream; END_STREAM maps to TCP FIN; a TCP RST is RST_STREAM with
CONNECT_ERROR `0x0a`. Cites HCON-001, HCON-005, HCON-010, H2CON-001..H2CON-012.

### T-H3-CONNECT — HTTP/3 plain CONNECT

```text
C -> S: QUIC handshake, HTTP/3 control stream + SETTINGS
C -> S: HEADERS stream 0
        :method = CONNECT
        :authority = example.com:443
        END_HEADERS
S -> target: TCP connect example.com:443
S -> C: HEADERS stream 0
        :status = 200
        END_HEADERS
C -> S: DATA stream 0 "GET / HTTP/1.1" CRLF CRLF
S -> target: same bytes
target -> S: response bytes
S -> C: DATA stream 0 response bytes
C -> S: stream 0 FIN
S -> target: FIN
target -> S: FIN
S -> C: stream 0 FIN
```

Invariants: the request stream stays open; only DATA is permitted after CONNECT; FIN is mirrored;
a TCP RST is a stream error H3_CONNECT_ERROR `0x010f`. Cites HCON-001, HCON-005, HCON-010,
H3CON-001..H3CON-013.

### T-H2-EXT-CONNECT — HTTP/2 Extended CONNECT

```text
S -> C: SETTINGS_ENABLE_CONNECT_PROTOCOL = 1
C -> S: HEADERS stream 3
        :method = CONNECT
        :protocol = websocket
        :scheme = https
        :path = /chat
        :authority = server.example.com
        END_HEADERS
S: establishes a tunnel to the WebSocket service named by :protocol
S -> C: HEADERS stream 3
        :status = 200
        END_HEADERS
C <-> S: tunneled bytes for the :protocol service
```

Invariants: `:scheme` and `:path` are present; the server does not dial `server.example.com` merely
because it is in `:authority`. Cites HEXT2-001..HEXT2-008.

### T-H3-EXT-CONNECT — HTTP/3 Extended CONNECT and unknown protocol

```text
S -> C: SETTINGS_ENABLE_CONNECT_PROTOCOL = 0x08, value 1
C -> S: HEADERS stream 4
        :method = CONNECT
        :protocol = unknown-proto
        :scheme = https
        :path = /x
        :authority = proxy.example.org
        END_HEADERS
S -> C: HEADERS stream 4
        :status = 501
        END_HEADERS
S -> C: optional problem details body
```

Invariants: the client may use Extended CONNECT only after the setting; an unknown protocol is
answered with 501. Cites HEXT3-001..HEXT3-004.

### T-H3-DATAGRAM-SETTINGS — HTTP/3 Datagram negotiation

```text
C -> S: SETTINGS max_datagram_frame_size = 65535
C -> S: SETTINGS_H3_DATAGRAM = 1
S -> C: SETTINGS max_datagram_frame_size = 65535
S -> C: SETTINGS_H3_DATAGRAM = 1
C -> S: QUIC DATAGRAM frame, payload 00 00 04 D2
S -> C: QUIC DATAGRAM frame, payload 00 00 04 D3
```

Failure variants: either side sends SETTINGS_H3_DATAGRAM `0` (QUIC DATAGRAM frames forbidden) or
`2` (H3_SETTINGS_ERROR `0x0109`); an absent `max_datagram_frame_size` means no transport support and
the application must define the outcome. Cites HDG-010..HDG-013, H3DG-001..H3DG-007.

### T-HDG-CAPSULE — Capsule stream

```text
C -> S: CONNECT ... with Capsule-Protocol: ?1
S -> C: 200 ... with Capsule-Protocol: ?1
C -> S: Capsule 00 03 00 04 D2       # DATAGRAM, length 3, context 0, UDP payload 04 D2
C -> S: Capsule 0A 02 AA BB          # unknown type, dropped and skipped
C -> S: Capsule 00 01 00             # DATAGRAM, empty HTTP Datagram payload
```

Failure variant: adding `Content-Length` to the request or returning `204` makes the message
malformed. Cites HDG-014..HDG-029.

### T-CUDP — CONNECT-UDP tunnel

```text
C -> S: HEADERS
        :method = CONNECT
        :protocol = connect-udp
        :scheme = https
        :path = /.well-known/masque/udp/192.0.2.6/443/
        :authority = example.org
        capsule-protocol = ?1
S -> C: HEADERS
        :status = 200
        capsule-protocol = ?1
C -> S: HTTP Datagram, Quarter Stream ID 0, Context ID 0, UDP payload 04 D2
S -> target 192.0.2.6:443: UDP payload 04 D2
target -> S: UDP payload 04 D3
S -> C: HTTP Datagram, Quarter Stream ID 0, Context ID 0, UDP payload 04 D3
```

Invariants: Context ID 0 carries the unmodified UDP payload; non-zero Context IDs are 62-bit
varints; the UDP socket lives as long as the request stream. Cites CUDP-008, CUDP-014, CUDP-016,
CUDP-027..CUDP-040.

### T-CUDP-DNS — CONNECT-UDP with a DNS name

```text
C -> S: CONNECT-UDP target_host=example.com target_port=443
S: DNS query example.com A/AAAA
S: receives 192.0.2.6
S -> C: 200 + capsule-protocol = ?1
C <-> S: HTTP Datagrams with Context ID 0
```

Failure variant: the DNS answer is NXDOMAIN; the proxy rejects the request and returns
`Proxy-Status: proxy.example; error=dns_error`. Cites CUDP-017, CUDP-018, CUDP-040.

### T-CUL-WILDCARD — CONNECT-UDP-BIND wildcard

```text
C -> S: CONNECT-UDP with target_host=%2A target_port=%2A
        Connect-UDP-Bind: ?1
S -> C: 200
        Connect-UDP-Bind: ?1
        Proxy-Public-Address: "192.0.2.1:443"
C -> S: COMPRESSION_ASSIGN 11 08 02 04 C0 00 02 06 01 BB   # context 2 -> 192.0.2.6:443
S -> C: COMPRESSION_ACK 12 01 02
C -> S: HTTP Datagram Context ID 2, UDP payload 04 D2
S -> target 192.0.2.6:443: UDP payload 04 D2
target -> S: UDP payload 04 D3
S -> C: HTTP Datagram Context ID 2, UDP payload 04 D3
```

Uncompressed variant: `11 02 04 00` registers context `4` with IP Version 0; a datagram
`04 04 C0 00 02 06 01 BB 04 D2` targets `192.0.2.6:443` with payload `04 D2`. Cites
CUL-001..CUL-013, CUL-024..CUL-041.

### T-CUL-CLOSE — context close

```text
S -> C: COMPRESSION_CLOSE 13 01 02
C -> S: HTTP Datagram Context ID 2, UDP payload 04 D2   # reordered after close
S: discards the datagram silently
```

Invariants: no further datagrams are sent with a closed Context ID; a closed ID is not reused.
Cites CUL-019..CUL-023.

