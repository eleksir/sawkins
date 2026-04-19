# Conformance trace index

The normative trace bodies are in `model/traces.md`. This file is the vector index for them.

| ID | Scenario | Requirements | Expected outcome | Trace |
|---|---|---|---|---|
| <a id="T-S5-CONNECT"></a>T-S5-CONNECT | No-auth CONNECT | S5-001..S5-005, S5-012..S5-017, S5-019..S5-023 | Negotiation succeeds, one request is parsed, a success reply carries the server-assigned BND, then bytes relay. | `model/traces.md` §SOCKS5 |
| <a id="T-S5-AUTH"></a>T-S5-AUTH | Username/password CONNECT | S5-004, S5-010, SA-001..SA-006 | `01 00` success then request; `01 01` failure then close. | `model/traces.md` §SOCKS5 |
| <a id="T-S5-BIND"></a>T-S5-BIND | Two-reply BIND | S5-024 | First reply is the listen endpoint; second is the connecting host. | `model/traces.md` §SOCKS5 |
| <a id="T-S5-UDP"></a>T-S5-UDP | UDP ASSOCIATE relay | S5-025..S5-032 | Relay endpoint in the reply; UDP header on every datagram; association ends with the TCP control connection. | `model/traces.md` §SOCKS5 |
| <a id="T-DNS-UDP-TCP"></a>T-DNS-UDP-TCP | Truncation fallback | R1035-019, R2181-004, R7766-001..R7766-005 | TC=1 over UDP causes a TCP retry on the same question. | `model/traces.md` §DNS |
| <a id="T-DNS-TCP-PIPELINE"></a>T-DNS-TCP-PIPELINE | Pipelined out-of-order responses | R7766-007..R7766-011 | Both responses match by ID and question tuple. | `model/traces.md` §DNS |
| <a id="T-DOT"></a>T-DOT | DoT session | R7858-001..R7858-015 | TLS first, two-octet framing, pipelining, close-notify. | `model/traces.md` §DNS |
| <a id="T-DOH"></a>T-DOH | DoH exchange | R8484-001..R8484-013 | GET or POST, 2xx is a valid DNS response, Age reduces the DNS TTL. | `model/traces.md` §DNS |
| <a id="T-DOQ"></a>T-DOQ | DoQ transaction | R9250-001..R9250-019 | ALPN doq, one stream per query, ID 0, FIN on both sides. | `model/traces.md` §DNS |

## HTTP encrypted proxy traces

| ID | Scenario | Requirements | Expected outcome | Trace |
|---|---|---|---|---|
| <a id="T-H2-CONNECT"></a>T-H2-CONNECT | HTTP/2 plain CONNECT | HCON-001, HCON-005, HCON-010, H2CON-001..H2CON-012 | A 2xx HEADERS opens the stream tunnel; DATA relays both ways; END_STREAM maps to FIN; TCP RST maps to CONNECT_ERROR `0x0a`. | `model/traces.md` §HTTP encrypted proxy |
| <a id="T-H3-CONNECT"></a>T-H3-CONNECT | HTTP/3 plain CONNECT | HCON-001, HCON-005, HCON-010, H3CON-001..H3CON-013 | A 2xx HEADERS opens the stream tunnel; DATA relays both ways; FIN is mirrored; TCP RST maps to H3_CONNECT_ERROR `0x010f`. | `model/traces.md` §HTTP encrypted proxy |
| <a id="T-H2-EXT-CONNECT"></a>T-H2-EXT-CONNECT | HTTP/2 Extended CONNECT | HEXT2-001..HEXT2-008 | SETTINGS 0x08=1 permits `:protocol`; the proxy does not dial `:authority`; it tunnels to the service named by `:protocol`. | `model/traces.md` §HTTP encrypted proxy |
| <a id="T-H3-EXT-CONNECT"></a>T-H3-EXT-CONNECT | HTTP/3 Extended CONNECT | HEXT3-001..HEXT3-004 | SETTINGS 0x08=1 permits `:protocol`; an unknown protocol gets 501. | `model/traces.md` §HTTP encrypted proxy |
| <a id="T-H3-DATAGRAM-SETTINGS"></a>T-H3-DATAGRAM-SETTINGS | HTTP/3 Datagram negotiation | HDG-010..HDG-013, H3DG-001..H3DG-007 | Both SETTINGS_H3_DATAGRAM and max_datagram_frame_size gate QUIC DATAGRAM frames; a value of 2 or a missing transport parameter is an error. | `model/traces.md` §HTTP encrypted proxy |
| <a id="T-HDG-CAPSULE"></a>T-HDG-CAPSULE | Capsule stream and DATAGRAM capsule | HDG-014..HDG-029 | DATAGRAM capsules carry HTTP Datagrams; unknown capsule types are skipped; Content-Length makes the message malformed. | `model/traces.md` §HTTP encrypted proxy |
| <a id="T-CUDP"></a>T-CUDP | CONNECT-UDP tunnel | CUDP-008, CUDP-014, CUDP-016, CUDP-027..CUDP-040 | Extended CONNECT with `:protocol = connect-udp`; Context ID 0 carries unmodified UDP payloads; Context IDs route datagrams. | `model/traces.md` §HTTP encrypted proxy |
| <a id="T-CUDP-DNS"></a>T-CUDP-DNS | CONNECT-UDP with a DNS-name target | CUDP-017, CUDP-018, CUDP-040 | The proxy resolves the target before the 2xx; failure rejects with Proxy-Status dns_error. | `model/traces.md` §HTTP encrypted proxy |
| <a id="T-CUL-WILDCARD"></a>T-CUL-WILDCARD | CONNECT-UDP-BIND wildcard | CUL-001..CUL-013, CUL-024..CUL-041 | `%2A/%2A` requests bound proxying; Proxy-Public-Address assigns tuples; COMPRESSION_ASSIGN registers compressed and uncompressed contexts. | `model/traces.md` §HTTP encrypted proxy |
| <a id="T-CUL-CLOSE"></a>T-CUL-CLOSE | CONNECT-UDP-BIND context close | CUL-019..CUL-023 | COMPRESSION_CLOSE stops new sends; reordered datagrams for the closed ID are discarded. | `model/traces.md` §HTTP encrypted proxy |

