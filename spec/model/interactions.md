# Interaction matrix

One row per pair/tuple of requirements that share state, a trigger, a resource, or a derived field.
The discriminator or precedence is normative; the vector exercises it.

| Requirements | Shared | Discriminator / precedence | Vector |
|---|---|---|---|
| S5-004, S5-010 | negotiated method | The method selected in S5-004 determines which sub-negotiation S5-010 enters. No-auth proceeds directly; user/password enters SA-001. | V-S5-GREET-1, V-SA-AUTH-1 |
| S5-013, S5-020 | CMD vs REP | CMD is in the request; REP is in the reply. A supported CMD that fails maps to a REP; an unsupported CMD maps to REP 7. | V-S5-REQ-CONNECT-1, V-S5-REPLY-ERR-1 |
| S5-025, S5-026, S5-030 | UDP association state | The TCP control connection owns the association. Association end (S5-026) stops source filtering and relay; the recorded client IP (S5-030) applies only while the association lives. | V-S5-UDP-ASSOC-2, V-S5-UDP-DROP-1 |
| S5-031, S5-032, S5-033 | FRAG state | If fragmentation is supported, FRAG is buffered and timed (S5-031/S5-032). If not, any FRAG other than 0 is dropped (S5-033). | V-S5-FRAG-1, V-S5-FRAG-2 |
| R1035-012, R2181-002 | TTL zero | TTL 0 from the wire means no caching (R1035-012). A TTL with the MSB set is treated as 0 (R2181-002). Both lead to no cache entry. | V-DNS-TTL-ZERO-1, V-DNS-TTL-CLAMP-1 |
| R1035-019, R2181-004 | UDP size and TC | The 512-byte UDP limit triggers truncation; TC is set when the full RRSet does not fit. The client then retries over TCP. | V-DNS-UDP-512-1 |
| R7766-010, R7858-010, R9250-007, R8484-008 | response correlation | TCP/DoT use Message ID plus the question tuple; DoQ uses the stream and mandates ID 0; DoH correlates by the HTTP exchange and recommends ID 0. The transport is the discriminator. | V-DNS-TCP-MATCH-1, V-DOT-MATCH-1, V-DOQ-ID-1, V-DOH-ID-1 |
| R6891-011, R6891-013 | payload size | A size below 512 is raised to 512 (R6891-011); the advertised size is not reused beyond the transaction (R6891-013). | V-EDNS-PAYLOAD-1, V-EDNS-PAYLOAD-2 |
| R2308-001, R2308-002 | negative cache key | NXDOMAIN is keyed by QNAME/QCLASS and blocks all types; NODATA is keyed by QNAME/QTYPE/QCLASS and blocks only that type. | V-DNS-NEG-1, V-DNS-NEG-2 |
| R7858-016, R8310-005 | usage profile | Opportunistic may fall back; Strict must not fall back to Opportunistic within a query. The profile is the discriminator. | V-DOT-PROFILE-OPP-1, V-DOT-PROFILE-STRICT-1 |
| R9250-009, R9250-019 | DoQ 0-RTT vs forwarding | 0-RTT is limited to replayable opcodes; forwarding from another transport always sets ID 0. They apply at different points. | V-DOQ-0RTT-1, V-DOQ-ID-2 |
| R9460-003, R9460-005 | SVCB alias mode | AliasMode (priority 0) selects the alias path; the non-zero chain limit bounds how many aliases are followed. | V-DNS-RR-SVCB-3, V-DNS-RR-SVCB-4 |
| R8484-010, R8484-011 | HTTP status | 2xx is a valid DNS response regardless of RCODE; non-2xx is not a DNS reply. | V-DOH-STATUS-1 |
| R4035-001, R4035-002 | DNSSEC bits | A validating stub sets DO; a non-validating stub should not set CD. The validation role is the discriminator. | V-EDNS-DO-1, V-DNS-CD-1 |
| R6891-005, R6891-007 | OPT options | The message may contain at most one OPT RR; within it, unknown option codes are ignored. Different levels of the same structure. | V-EDNS-OPT-2, N-EDNS-004 |
| HCON-005, H2CON-007..H2CON-009 | tunnel close | A 2xx switches to tunnel mode; END_STREAM and TCP FIN are the HTTP/2 representation of the close. The HTTP/2 stream is the discriminator. | V-HCON-2XX-1, V-H2CON-FIN-1 |
| HCON-005, H3CON-007..H3CON-008 | tunnel close | A 2xx switches to tunnel mode; request-stream FIN maps to TCP FIN and TCP FIN maps to send-stream FIN. The HTTP/3 stream is the discriminator. | V-HCON-2XX-1, V-H3CON-FIN-1 |
| H2CON-002, HEXT2-005 | `:scheme` and `:path` | Plain CONNECT omits them; Extended CONNECT includes them. `:protocol` is the discriminator. | V-H2CON-HEADERS-1, V-HEXT2-HEADERS-1 |
| H3CON-002, HEXT3-001 | `:scheme` and `:path` | Plain HTTP/3 CONNECT omits them; HTTP/3 Extended CONNECT includes them and uses the same semantics as HTTP/2. `:protocol` is the discriminator. | V-H3CON-HEADERS-1, V-HEXT3-SETTINGS-1 |
| H2CON-006, HDG-018 | stream frame use | Plain CONNECT permits DATA and stream-management frames; after Capsule Protocol negotiation the stream carries Capsule bytes. The Capsule-Protocol negotiation is the discriminator. | V-H2CON-BODY-1, V-HDG-CAPSULE-1 |
| H3CON-006, HDG-018 | stream frame use | Plain CONNECT permits DATA; the Capsule Protocol makes the data stream a Capsule sequence. The Capsule-Protocol negotiation is the discriminator. | V-H3CON-BODY-1, V-HDG-CAPSULE-1 |
| HDG-010, HDG-011, H3DG-001..H3DG-003 | QUIC DATAGRAM gating | Both SETTINGS_H3_DATAGRAM and max_datagram_frame_size must permit the frame. Either gate can forbid it. | V-HDG-SETTINGS-1, V-H3DG-TP-1 |
| HDG-004, HDG-005, CUDP-031, CUDP-033 | stream and context identity | Quarter Stream ID identifies the HTTP/3 request stream; Context ID identifies the UDP semantics inside the datagram. They are distinct varint namespaces. | V-HDG-H3DGRAM-1, V-CUDP-CTXID-1 |
| CUDP-031, CUL-006 | Context ID 0 | Context ID 0 carries unmodified UDP payloads in unextended CONNECT-UDP; wildcard bind forbids it. The wildcard target is the discriminator. | V-CUDP-DGRAM-1, N-CUL-002 |
| CUDP-033, CUL-024, CUL-031 | datagram payload shape | The Context ID selects unmodified UDP payloads, uncompressed address plus payload, or compressed payload. Registration state is the discriminator. | V-CUDP-DGRAM-1, V-CUL-UNCOMP-1, V-CUL-COMP-1 |
| CUL-002, CUL-032 | bind enablement | The response header true and the request header true are both required to enable bind. One side alone does not enable it. | V-CUL-ENABLE-1 |
| CUL-016, CUL-017 | tuple ownership | One Context ID per tuple; a simultaneous peer registration closes the proxy-opened ID. The opener is the discriminator. | V-CUL-TUPLE-1 |
| HCON-008, HDG-019 | forbidden fields | A CONNECT response must not carry Content-Length or Transfer-Encoding; the Capsule Protocol also forbids Content-Length, Content-Type, and Transfer-Encoding. Different scopes, same field prohibition. | V-HCON-NO-TE-1, N-HDG-005 |
| HEXT2-001, HEXT3-001 | setting code | Both versions use code `0x08` but register it separately. The HTTP version is the discriminator. | V-HEXT2-SETTINGS-1, V-HEXT3-SETTINGS-1 |
| CUDP-023, CUDP-024 | response outcome | A 2xx plus Capsule Protocol is success; any non-2xx is a failed attempt. The status and Capsule response requirements are the discriminators. | V-CUDP-RESP-1, N-CUDP-006 |
| CUL-015, CUL-020 | uncompressed close | Closing the uncompressed Context ID stops new compressed registrations; closing an individual compressed Context ID stops datagrams for that ID. The Context ID kind is the discriminator. | N-CUL-008, V-CUL-CLOSE-1 |
| R1035-007, R6891-008 | RCODE derivation | The 12-bit RCODE is the header 4-bit RCODE combined with the OPT EXTENDED-RCODE as its upper 8 bits (R6891-008); when no OPT is present or EXTENDED-RCODE is 0, the header RCODE alone applies (R1035-007). | V-EDNS-RCODE-1 |
| R8484-012, R1035-012, R2181-002 | derived DNS TTL | A received TTL with the most significant bit set is treated as zero first (R2181-002); the HTTP Age is then subtracted from a positive TTL (R8484-012). A resulting TTL of zero is transaction-only and is not cached (R1035-012). | V-DOH-AGE-1, V-DNS-TTL-CLAMP-1 |
| R1035-019, R6891-011, R6891-014 | effective UDP payload size | Without an OPT record the 512-byte limit applies (R1035-019); with OPT the requestor's advertised size, floored at 512, is the maximum response size (R6891-011, R6891-014). | V-DNS-UDP-512-1, V-EDNS-PAYLOAD-3 |
| R1035-020, R1035-037 | UDP loss and reordering | Retransmission handles loss; order independence handles reordering. They are separate failure modes of the same UDP query. | V-DNS-RETRY-1 |
| R1035-035, R1035-038 | retry scheduling | Try another server before repeating one; the repeat interval is 2-5 s. | V-DNS-RETRY-1 |
| R2308-005, R2308-007, R2308-008 | cached negative response authority | The cached SOA is always added; a cached NXT is added if present; a cached SIG is added if present. The cached record set is the discriminator. | V-DNS-NEG-5 |
| R7766-015, R7766-018 | idle TCP session | Minimize idle time; close an idle session unless the peer signaled an idle timeout. | V-DNS-TCP-IDLE-1 |
| R9250-006, R9250-020 | DoQ stream FIN | The client sends the query and FIN; the server sends responses and FIN after the last response. The endpoint is the discriminator. | V-DOQ-FIN-1 |
| R9250-016, R9250-021 | DoQ connection reuse | Reuse is a connection-level option; pipelining is a client scheduling rule on an established connection. | V-DOQ-REUSE-1 |
| R9250-018, R9250-022, R9250-023 | DoQ cancellation | STOP_SENDING is mandatory; DOQ_REQUEST_CANCELLED is the preferred error code; the DNS transaction is abandoned. | V-DOQ-CANCEL-1 |
| R7830-001, R7830-002, R7830-003, R7830-004, R7830-005, R7830-006 | Padding option | Code 12 identifies the option; OPTION-LENGTH is the size; PADDING bytes should be zero but any value is accepted; the option occurs at most once; the padded message must fit the advertised payload size. | V-EDNS-PAD-1, N-EDNS-006 |
| R2782-002, R2782-003, R2782-004, R2782-005, R2782-006 | SRV target selection | Priority selects the lowest reachable target; weight orders equal-priority targets; each target must have address records and not be an alias; `.` means unavailable. | V-DNS-RR-SRV-2 |
| R9460-004, R9460-006 | SVCB consumer | A `.` TargetName uses the owner name; unrecognized SvcParams are ignored. | V-DNS-RR-SVCB-3 |

