# Negative and boundary cases

Each row is a negative vector with a concrete trigger and the required outcome. `N-` IDs are stored
in `index.json` with kind `negative`; they complement the positive vectors in `vectors.md`.

| ID | Trigger | Requirements | Required outcome | Source |
|---|---|---|---|---|
| <a id="N-S5-001"></a>N-S5-001 | Greeting `05 00` (NMETHODS=0). | S5-002, S5-003 | Reject the greeting and close; no method sub-negotiation. | S1 §3 |
| <a id="N-S5-002"></a>N-S5-002 | Greeting claims NMETHODS=5 but only 3 method octets arrive. | S5-002, S5-003 | Wait for the remaining octets; on timeout or close, discard the connection. | S1 §3 |
| <a id="N-S5-003"></a>N-S5-003 | Request `05 01 00 02 ...` (ATYP=2, unassigned). | S5-014, S5-015, S5-016, S5-020 | Reply REP=8 (address type not supported). | S1 §5, §6 |
| <a id="N-S5-004"></a>N-S5-004 | Request `05 04 00 01 ...` (CMD=4, unassigned). | S5-013, S5-020 | Reply REP=7 (command not supported). | S1 §4, §6 |
| <a id="N-S5-005"></a>N-S5-005 | Domain ATYP with length octet 0. | S5-015 | Reject the request; a zero-length domain is not a name. | S1 §5 |
| <a id="N-S5-006"></a>N-S5-006 | Request with RSV=0x01. | S5-012, S5-021 | Reject the request; RSV must be zero. | S1 §4, §6 |
| <a id="N-S5-007"></a>N-S5-007 | FRAG=0x7F (non-final fragment) with no later fragment. | S5-031, S5-032 | Hold the fragment until the reassembly timer (>=5 s), then abandon the queue. | S1 §7 |
| <a id="N-S5-008"></a>N-S5-008 | UDP datagram from a source IP other than the recorded client. | S5-030 | Drop the datagram. | S1 §7 |
| <a id="N-SA-001"></a>N-SA-001 | Auth request with ULEN=0. | SA-003 | Reject the request; ULEN is 1..255. | S2 §2 |
| <a id="N-SA-002"></a>N-SA-002 | Auth request with PLEN=0. | SA-003 | Reject the request; PLEN is 1..255. | S2 §2 |
| <a id="N-SA-003"></a>N-SA-003 | Auth request VER=0x02. | SA-002 | Reject the sub-negotiation. | S2 §2 |
| <a id="N-DNS-001"></a>N-DNS-001 | DNS message shorter than 12 octets. | R1035-001, R1035-002 | Cannot parse a header; reject or treat as FORMERR. | S3 §4.1.1 |
| <a id="N-DNS-002"></a>N-DNS-002 | A label length octet with top bits `01` or `10`. | R1035-017 | Reject the name; those encodings are reserved. | S3 §3.1 |
| <a id="N-DNS-003"></a>N-DNS-003 | Compression pointer that points to itself or forms a cycle. | R1035-014, R1035-016 | Detect the loop and reject the name; do not spin. | S3 §4.1.4 |
| <a id="N-DNS-004"></a>N-DNS-004 | Compression pointer offset beyond the message. | R1035-014 | Reject the name. | S3 §4.1.4 |
| <a id="N-DNS-005"></a>N-DNS-005 | RDLENGTH exceeds the remaining message octets. | R1035-013 | Reject the RR or message; do not read out of bounds. | S3 §4.1.3 |
| <a id="N-DNS-006"></a>N-DNS-006 | ANCOUNT/NSCOUNT/ARCOUNT exceed the records actually present. | R1035-008 | Reject the message as truncated or malformed. | S3 §4.1.1 |
| <a id="N-DNS-007"></a>N-DNS-007 | Header Z bits are not zero. | R1035-006 | Treat the message as malformed; do not rely on Z. | S3 §4.1.1 |
| <a id="N-DNS-008"></a>N-DNS-008 | UDP response larger than 512 octets without EDNS. | R1035-019, R2181-004 | Accept only the first 512 octets with TC=1; retry over TCP. | S3 §4.2.1 |
| <a id="N-DNS-009"></a>N-DNS-009 | TCP length prefix is `00 00`. | R1035-021 | Reject the empty message. | S3 §4.2.2 |
| <a id="N-DNS-010"></a>N-DNS-010 | TCP length prefix `FF FF` but fewer than 65535 message octets arrive. | R1035-021, R7766-013 | Wait for the remainder until the read timeout; do not parse a partial message. | S3 §4.2.2, S8 §8 |
| <a id="N-DNS-011"></a>N-DNS-011 | A response has QDCOUNT=0 and no question section. | R7766-010 | Match by Message ID only; do not require a question tuple. | S8 §7 |
| <a id="N-DNS-012"></a>N-DNS-012 | An RRSet has TTLs 30 and 60. | R2181-001 | Treat as an error; for an authoritative source use TTL 30. | S5 §5.2 |
| <a id="N-DNS-013"></a>N-DNS-013 | A CNAME chain loops back to an earlier name. | R1034-001, R2181-003 | Detect the loop and fail the resolution; do not follow forever. | S4 §4.3.2, S5 §10.1 |
| <a id="N-DNS-014"></a>N-DNS-014 | NXDOMAIN with no SOA in the authority section. | R2308-004 | Do not cache the negative answer. | S6 §5 |
| <a id="N-DOT-001"></a>N-DOT-001 | Cleartext DNS bytes sent to TCP 853. | R7858-004, R7858-005 | Do not process them as DNS; close the connection. | S9 §3.1 |
| <a id="N-DOT-002"></a>N-DOT-002 | TLS 1.1 offered to a DoT endpoint. | R8310-009 | Reject the handshake. | S10 §9 |
| <a id="N-DOT-003"></a>N-DOT-003 | SPKI fingerprint does not match the configured pin. | R7858-018 | Treat as a non-recoverable error and abort. | S9 §4.2 |
| <a id="N-DOH-001"></a>N-DOH-001 | DoH server returns HTTP 500 with no DNS body. | R8484-011 | Do not treat it as a DNS reply; apply HTTP error semantics. | S11 §4.2.1 |
| <a id="N-DOH-002"></a>N-DOH-002 | `application/dns-message` payload of 65536 bytes. | R8484-009 | Reject the payload. | S11 §6 |
| <a id="N-DOH-003"></a>N-DOH-003 | A server-push response offers an unconfigured URI. | R8484-002 | Ignore the URI; keep the configured URI. | S11 §3 |
| <a id="N-DOQ-001"></a>N-DOQ-001 | DoQ query with Message ID 1. | R9250-007 | Treat as a protocol error. | S12 §4.2.1, §4.3.3 |
| <a id="N-DOQ-002"></a>N-DOQ-002 | Two queries on one DoQ stream. | R9250-003, R9250-006 | Treat as a protocol error. | S12 §4.3.3 |
| <a id="N-DOQ-003"></a>N-DOQ-003 | STREAM FIN before all bytes of the length-prefixed message arrive. | R9250-004, R9250-006 | Treat as a protocol error. | S12 §4.3.3 |
| <a id="N-DOQ-004"></a>N-DOQ-004 | Unknown DoQ error code 0x99. | R9250-017 | Treat as DOQ_UNSPECIFIED_ERROR. | S12 §4.3.4 |
| <a id="N-EDNS-001"></a>N-EDNS-001 | Two OPT RRs in one query. | R6891-005 | Return FORMERR. | S13 §6.1.1 |
| <a id="N-EDNS-002"></a>N-EDNS-002 | OPT NAME is not the root domain. | R6891-006 | Treat the OPT as malformed. | S13 §6.1.2 |
| <a id="N-EDNS-003"></a>N-EDNS-003 | OPTION-LENGTH exceeds the remaining RDATA. | R6891-007 | Treat the option as malformed; reject the OPT. | S13 §6.1.2 |
| <a id="N-EDNS-004"></a>N-EDNS-004 | Unknown OPTION-CODE 0xFDE9. | R6891-007 | Ignore the option and continue. | S13 §6.1.2 |
| <a id="N-EDNS-005"></a>N-EDNS-005 | ECS SOURCE PREFIX-LENGTH 24 with 5 address octets. | R7871-004 | Return FORMERR. | S15 §6 |
| <a id="N-EDNS-006"></a>N-EDNS-006 | Two Padding options in one OPT RR. | R7830-002 | Treat the OPT as invalid. | S18 §3 |
| <a id="N-RR-001"></a>N-RR-001 | SVCB SvcParam keys 4 then 0. | R9460-002 | Reject the entire RRset. | S22 §2.2 |
| <a id="N-RR-002"></a>N-RR-002 | SVCB repeated SvcParamKey. | R9460-002 | Reject the entire RRset. | S22 §2.2 |
| <a id="N-RR-003"></a>N-RR-003 | NSEC type bitmap length 0 or greater than 32. | R4034-004 | Reject the NSEC. | S23 §4.1.2 |
| <a id="N-RR-004"></a>N-RR-004 | DNSKEY Protocol field 2. | R4034-001 | Treat the DNSKEY as invalid. | S23 §2.1.2 |
| <a id="N-RR-005"></a>N-RR-005 | CAA Tag Length 0. | R8659-001 | Treat the CAA as malformed. | S21 §4.1 |
| <a id="N-RR-006"></a>N-RR-006 | NAPTR with both REGEXP and REPLACEMENT non-empty. | R3403-002 | Treat the record as an error; ignore or reject. | S20 §4.1 |

## Hardening note

N-DNS-003 and N-DNS-004 (compression-pointer cycle and out-of-range offset) are hardening cases
derived from the pointer format. RFC 1035 requires programs to understand pointers but does not
state an explicit loop-detection MUST. They are kept as robustness cases; a failure on them is not a
source-conformance failure unless the implementation hangs or reads out of bounds.

## HTTP CONNECT, Extended CONNECT, and HTTP Datagrams

| ID | Trigger | Requirements | Required outcome | Source |
|---|---|---|---|---|
| <a id="N-HCON-001"></a>N-HCON-001 | `CONNECT example.com HTTP/1.1` with no port. | HCON-002, HCON-003, HCON-004 | Reject the request with 400; there is no default port. | S25 §9.3.6 |
| <a id="N-HCON-002"></a>N-HCON-002 | A 2xx CONNECT response carries `Content-Length: 10`. | HCON-008, HCON-009 | The server is non-conforming; the client ignores the field and enters tunnel mode. | S25 §9.3.6 |
| <a id="N-HCON-003"></a>N-HCON-003 | `CONNECT example.com:0 HTTP/1.1`. | HCON-004 | Reject with 400; port 0 is not a valid tunnel port. | S25 §9.3.6 |
| <a id="N-H2CON-001"></a>N-H2CON-001 | Plain HTTP/2 CONNECT includes `:scheme = https`. | H2CON-002, H2CON-003 | The request is malformed and produces a stream error PROTOCOL_ERROR. | S26 §8.5, §8.1.1 |
| <a id="N-H2CON-002"></a>N-H2CON-002 | After the 200 HEADERS, the peer sends a HEADERS frame on the connected stream. | H2CON-006, H2CON-013 | The frame is a stream error; only DATA and stream management frames are allowed. | S26 §8.5 |
| <a id="N-H3CON-001"></a>N-H3CON-001 | Plain HTTP/3 CONNECT includes `:path = /`. | H3CON-002, H3CON-003, H3S-001 | The request is malformed and produces a stream error H3_MESSAGE_ERROR. | S27 §4.4, §4.1.2 |
| <a id="N-H3CON-002"></a>N-H3CON-002 | After CONNECT completes, the peer sends a HEADERS frame on the stream. | H3CON-006, H3S-002 | Connection error H3_FRAME_UNEXPECTED `0x0105`. | S27 §4.4 |
| <a id="N-H3CON-003"></a>N-H3CON-003 | Client resets the CONNECT stream. | H3CON-011, H3CON-012 | The proxy closes the TCP connection and, if permitted, performs the same reset and sends TCP RST. | S27 §4.4 |
| <a id="N-HEXT2-001"></a>N-HEXT2-001 | Extended CONNECT has `:protocol = websocket` but omits `:scheme` and `:path`. | HEXT2-005, HEXT2-006 | The request is malformed and produces a stream error PROTOCOL_ERROR. | S28 §4 |
| <a id="N-HEXT2-002"></a>N-HEXT2-002 | Client sends Extended CONNECT before receiving SETTINGS_ENABLE_CONNECT_PROTOCOL. | HEXT2-008 | A non-supporting peer detects a malformed request and produces a stream error. | S28 §3 |
| <a id="N-HEXT3-001"></a>N-HEXT3-001 | Client sends HTTP/3 Extended CONNECT before the server advertises setting `0x08 = 1`. | HEXT3-002 | The request is malformed and is rejected as H3_MESSAGE_ERROR. | S29 §3, S27 §4.1.2 |
| <a id="N-HDG-001"></a>N-HDG-001 | Peer sends a QUIC DATAGRAM frame when SETTINGS_H3_DATAGRAM has not been both sent and received as 1. | HDG-011 | The frame is not permitted; a conforming endpoint MUST NOT send it. | S30 §2.1.1 |
| <a id="N-HDG-002"></a>N-HDG-002 | `SETTINGS_H3_DATAGRAM = 2`. | HDG-010 | Terminate the connection with H3_SETTINGS_ERROR `0x0109`. | S30 §2.1.1 |
| <a id="N-HDG-003"></a>N-HDG-003 | HTTP/3 Datagram Quarter Stream ID `2^60`. | HDG-005 | HTTP/3 connection error H3_DATAGRAM_ERROR `0x33`. | S30 §2.1 |
| <a id="N-HDG-004"></a>N-HDG-004 | QUIC DATAGRAM frame with no payload. | HDG-006 | HTTP/3 connection error H3_DATAGRAM_ERROR `0x33`. | S30 §2.1 |
| <a id="N-HDG-005"></a>N-HDG-005 | A Capsule Protocol message carries `Content-Length`. | HDG-019, HDG-029 | The message is malformed; the receiver treats it as a Capsule Protocol processing error. | S30 §3.2, §3.3 |
| <a id="N-HDG-006"></a>N-HDG-006 | A `204` response carries `Capsule-Protocol: ?1`. | HDG-020, HDG-032, HDG-023 | The response is malformed; 204 is prohibited on Capsule responses. | S30 §3.2, §3.4 |
| <a id="N-HDG-008"></a>N-HDG-008 | Quarter Stream ID maps to a stream that cannot be created because of client-initiated bidirectional stream limits. | HDG-009 | Treat as HTTP/3 connection error H3_ID_ERROR `0x0108`. | S30 §2.1 |
| <a id="N-HDG-009"></a>N-HDG-009 | Capsule Length is 16 but only 8 value octets remain in the stream. | HDG-029 | Treat the message as malformed or incomplete HTTP; do not parse a partial Capsule. | S30 §3.3 |
| <a id="N-H3DG-001"></a>N-H3DG-001 | DATAGRAM frame arrives when `max_datagram_frame_size` was absent. | H3DG-003 | Terminate the connection with PROTOCOL_VIOLATION. | S32 §3 |
| <a id="N-H3DG-002"></a>N-H3DG-002 | Peer advertised `max_datagram_frame_size = 1000`; sender emits a 1200-octet DATAGRAM frame. | H3DG-002, H3DG-003 | Terminate the connection with PROTOCOL_VIOLATION. | S32 §3 |
| <a id="N-SF-001"></a>N-SF-001 | `Capsule-Protocol: "true"`. | HDG-021, SF-003 | The value is a String, not a Boolean, so the field is handled as absent. | S30 §3.4, S35 §2.2 |
| <a id="N-SF-002"></a>N-SF-002 | `Connect-UDP-Bind: ?1, ?1` (two members). | CUL-032, SF-003 | The field type becomes a List, so it is handled as absent and bind is not enabled. | S34 §6, S35 §2.2 |

## CONNECT-UDP and CONNECT-UDP-BIND

| ID | Trigger | Requirements | Required outcome | Source |
|---|---|---|---|---|
| <a id="N-CUDP-001"></a>N-CUDP-001 | `target_port = 0`. | CUDP-012 | Reject the request; the port range is 1 through 65535. | S31 §3 |
| <a id="N-CUDP-002"></a>N-CUDP-002 | `:protocol = connect-udp` but `:path` is empty. | CUDP-027, CUDP-028 | The request is malformed; the proxy rejects it. | S31 §3.4 |
| <a id="N-CUDP-003"></a>N-CUDP-003 | Context ID 0 datagram with a 65528-octet UDP Proxying Payload. | CUDP-036, CUDP-043 | Abort the corresponding request stream. | S31 §5 |
| <a id="N-CUDP-004"></a>N-CUDP-004 | Non-connected UDP socket receives a packet from `198.51.100.7:53` when the target tuple is `192.0.2.6:443`. | CUDP-019 | Discard the packet; do not forward it. | S31 §3.1 |
| <a id="N-CUDP-005"></a>N-CUDP-005 | `target_host = missing.example` returns NXDOMAIN. | CUDP-018, CUDP-041 | Reject the request and send `Proxy-Status` with `error=dns_error`. | S31 §3.1, S36 §2.3.2 |
| <a id="N-CUDP-006"></a>N-CUDP-006 | Proxy replies `404` to a CONNECT-UDP request. | CUDP-024, CUDP-030 | The client treats the attempt as failed and aborts the request. | S31 §3.1, §3.5 |
| <a id="N-CUDP-007"></a>N-CUDP-007 | Configured template uses `{+target_host}`. | CUDP-005 | The client rejects its configuration and sends no request. | S31 §2 |
| <a id="N-CUDP-008"></a>N-CUDP-008 | Expanded `target_host` is the empty string. | CUDP-010 | Reject the request; target_host must not be empty. | S31 §3 |
| <a id="N-CUL-001"></a>N-CUL-001 | `target_host = %2A` and `target_port = 443`. | CUL-005, CUL-042 | Respond `400`; a wildcard in only one variable is malformed. | S34 §2 |
| <a id="N-CUL-002"></a>N-CUL-002 | Wildcard bind active; peer sends an HTTP Datagram with Context ID 0. | CUL-006, CUL-043 | Abort the request stream. | S34 §3 |
| <a id="N-CUL-003"></a>N-CUL-003 | Two COMPRESSION_ASSIGN capsules both use Context ID `2`. | CUL-014 | Treat the second capsule as malformed; a repeated Context ID is forbidden. | S34 §3.1 |
| <a id="N-CUL-004"></a>N-CUL-004 | COMPRESSION_ACK for Context ID `8` that was never assigned. | CUL-018 | Treat the ACK capsule as malformed. | S34 §3.2 |
| <a id="N-CUL-005"></a>N-CUL-005 | COMPRESSION_CLOSE carries Context ID `0`. | CUL-022 | Treat the capsule as malformed. | S34 §3.3 |
| <a id="N-CUL-006"></a>N-CUL-006 | A second uncompressed context is opened while the first is still open. | CUL-028 | Treat the second capsule as malformed. | S34 §4 |
| <a id="N-CUL-007"></a>N-CUL-007 | Context `2` is registered to `192.0.2.6:443`; a second registration uses the same tuple. | CUL-016, CUL-017 | Treat the duplicate tuple registration as malformed; close a proxy-opened duplicate. | S34 §3.1 |
| <a id="N-CUL-008"></a>N-CUL-008 | Uncompressed Context ID is closed; proxy then attempts to open a new compressed Context ID. | CUL-015 | The proxy does not send the new COMPRESSION_ASSIGN. | S34 §3.1 |
| <a id="N-CUL-009"></a>N-CUL-009 | Client receives COMPRESSION_ASSIGN with IP Version 0. | CUL-030 | Treat the capsule as malformed. | S34 §4 |

