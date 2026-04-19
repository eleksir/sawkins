# Coverage matrix

Every in-scope construct group is mapped to a card, a vector, a target component, and a status.
`out-of-scope` rows carry a reason. A source section with no row is a gap; the groups below cover the
declared scope in `README.md`.

A `*` or `A..B` in the vector column is a derived family notation. The individual IDs are stored in
`index.json`; the family notation is not itself a stored ID.

| Source | Construct group | Requirement(s) | Vector(s) | Target | Status |
|---|---|---|---|---|---|
| S1 | Method greeting and selection | S5-001..S5-010 | V-S5-GREET-1, V-S5-GREET-2, V-S5-GSSAPI-1 | proxy/negotiate (S5-008 not-targeted) | covered |
| S1 | Request format, CMD, ATYP, port | S5-012..S5-018 | V-S5-REQ-CONNECT-1, V-S5-REQ-DOMAIN-1, V-S5-REQ-IPV6-1, V-S5-ACL-1 | proxy/request | covered |
| S1 | Reply format, REP, RSV, failure close | S5-019..S5-022 | V-S5-REPLY-1, V-S5-REPLY-ERR-1 | proxy/reply | covered |
| S1 | CONNECT bound endpoint | S5-023 | V-S5-REPLY-1 | proxy/reply | covered |
| S1 | BIND two replies | S5-024 | V-S5-BIND-1 | proxy/reply | covered |
| S1 | UDP ASSOCIATE and association lifetime | S5-025..S5-027 | V-S5-UDP-ASSOC-1, V-S5-UDP-ASSOC-2 | proxy/udp | covered |
| S1 | UDP header, relay encapsulation, source filtering | S5-028..S5-030 | V-S5-UDP-HDR-1, V-S5-UDP-DROP-1 | proxy/udp | covered |
| S1 | FRAG and reassembly timer | S5-031..S5-033 | V-S5-FRAG-1, V-S5-FRAG-2, N-S5-007 | proxy/udp | covered |
| S1 | Method-dependent encapsulation | S5-011, S5-034 | none: GSSAPI mechanism out of scope | not-targeted | out-of-scope: GSSAPI mechanism |
| S1 | Client close on 0xFF | none | none | none | out-of-scope: SOCKS5 client role |
| S1 | UDP API buffer-space reduction | none | none | none | out-of-scope: client programming interface |
| S1 | Security considerations | none | none | none | out-of-scope: advisory |
| S2 | Username/password sub-negotiation | SA-001..SA-006 | V-SA-AUTH-1, V-SA-AUTH-FAIL-1, N-SA-001..N-SA-003 | proxy/negotiate | covered |
| S3 | Character case, preferred syntax, and size limits | R1035-017, R1035-018, R1035-034, R1035-036 | V-DNS-NAME-2, V-DNS-NAME-3, V-DNS-CASE-1 | dns/wire (R1035-034 not-targeted: advisory zone-name syntax) | covered |
| S3 | Name space and encoding | R1035-010, R1035-014..R1035-016 | V-DNS-NAME-1, V-DNS-COMP-1, N-DNS-002..N-DNS-004 | dns/wire | covered |
| S3 | RR format, TYPE/QTYPE/CLASS/QCLASS | R1035-011..R1035-013, R1035-022..R1035-024 | V-DNS-RR-1, V-DNS-RR-TYPES-1 | dns/wire | covered |
| S3 | Standard RR RDATA | R1035-025..R1035-033 | V-DNS-RR-A-1, V-DNS-RR-CNAME-1, V-DNS-RR-SOA-1, V-DNS-RR-TXT-1, V-DNS-RR-MX-1, V-DNS-RR-HINFO-1, V-DNS-RR-WKS-1, V-DNS-RR-MAIL-1 | dns/wire | covered |
| S3 | Message, header, question | R1035-001..R1035-009 | V-DNS-HDR-1, V-DNS-Q-1, N-DNS-001, N-DNS-006, N-DNS-007 | dns/wire | covered |
| S3 | UDP transport and retransmission | R1035-019, R1035-020, R1035-035, R1035-037, R1035-038 | V-DNS-UDP-512-1, V-DNS-RETRY-1, N-DNS-008 | dns/transport/udp | covered |
| S3 | TCP transport | R1035-021 | V-DNS-TCP-LEN-1, N-DNS-009, N-DNS-010 | dns/transport/tcp | covered |
| S4 | Resolver CNAME/§7.3 processing | R1034-001 | V-DNS-CNAME-1, N-DNS-013 | dns/resolver | covered |
| S3 | Master files (§5) | none | none | none | out-of-scope: no zone files |
| S3 | Name server implementation (§6) | none | none | none | out-of-scope: no DNS server |
| S3 | Mail support (§8) | none | none | none | out-of-scope: no mail resolution |
| S5 | RRSet TTL, TTL range, CNAME exclusivity, TC | R2181-001..R2181-004 | V-DNS-TTL-RRSET-1, V-DNS-TTL-CLAMP-1, V-DNS-CNAME-2, V-DNS-UDP-512-1 | dns/cache (R2181-004 not-targeted: server role) | covered |
| S6 | Negative caching | R2308-001..R2308-008 | V-DNS-NEG-1..V-DNS-NEG-5, N-DNS-014 | dns/cache (R2308-005, R2308-007, R2308-008 not-targeted: server role) | covered |
| S7 | AAAA | R3596-001, R3596-002 | V-DNS-RR-AAAA-1 | dns/wire | covered |
| S8 | Transport selection and TCP behavior | R7766-001..R7766-018 | V-DNS-TRANSPORT-1, V-DNS-TRANSPORT-2, V-DNS-TCP-*; N-DNS-010, N-DNS-011 | dns/transport/tcp | covered |
| S9 | DoT session, framing, reuse, profiles | R7858-001..R7858-019 | V-DOT-*; N-DOT-001, N-DOT-003 | dns/transport/dot | covered |
| S10 | Strict/Opportunistic, auth, TLS profile | R8310-001..R8310-015 | V-DOT-PROFILE-*, V-DOT-PIN-1, V-DOT-TLS-*; N-DOT-002 | dns/transport/dot | covered |
| S11 | DoH URI, GET/POST, media type, cache | R8484-001..R8484-013 | V-DOH-*; N-DOH-* | dns/transport/doh | covered |
| S11 | DoH server GET/POST support and freshness lifetime | none | none | none | out-of-scope: no DoH server |
| S12 | DoQ connection, streams, IDs, errors, padding | R9250-001..R9250-023 | V-DOQ-*; N-DOQ-* | dns/transport/doq (R9250-020 not-targeted: server role) | covered |
| S12 | DoQ server address validation and zone-transfer concurrency | none | none | none | out-of-scope: no DoQ server |
| S13 | OPT, extended RCODE, payload, options | R6891-001..R6891-014 | V-EDNS-OPT-*, V-EDNS-RCODE-1, V-EDNS-VERSION-1, V-EDNS-DO-1, V-EDNS-PAYLOAD-*; N-EDNS-* | dns/wire (R6891-004,012,013,014 not-targeted: policy/cache outside the codec) | covered |
| S14 | NSID format | R5001-001..R5001-003 | V-EDNS-NSID-1 | dns/wire | covered |
| S15 | ECS format | R7871-001..R7871-004 | V-EDNS-ECS-1..V-EDNS-ECS-3 | dns/wire | covered |
| S16 | Cookies format | R7873-001..R7873-003 | V-EDNS-COOKIE-1, V-EDNS-COOKIE-2 | dns/wire (R7873-002 not-targeted: cookie state machine out of scope) | covered |
| S17 | EXPIRE format | R7314-001..R7314-003 | V-EDNS-EXPIRE-1, V-EDNS-EXPIRE-2 | dns/wire | covered |
| S18 | Padding format | R7830-001..R7830-006 | V-EDNS-PAD-1, N-EDNS-006 | dns/wire | covered |
| S14, S15, S16, S17 | Protocol state machines of NSID/ECS/Cookies/EXPIRE | none | none | none | out-of-scope: format only |
| S19 | SRV | R2782-001..R2782-006 | V-DNS-RR-SRV-1, V-DNS-RR-SRV-2 | dns/wire (R2782-002..R2782-006 not-targeted: SRV target selection not used) | covered |
| S20 | NAPTR | R3403-001, R3403-002 | V-DNS-RR-NAPTR-1, V-DNS-RR-NAPTR-2; N-RR-006 | dns/wire | covered |
| S21 | CAA | R8659-001, R8659-002 | V-DNS-RR-CAA-1, V-DNS-RR-CAA-2; N-RR-005 | dns/wire | covered |
| S22 | SVCB/HTTPS | R9460-001..R9460-006 | V-DNS-RR-SVCB-1..V-DNS-RR-SVCB-5; N-RR-001, N-RR-002 | dns/wire (R9460-004, R9460-005, R9460-006 not-targeted: SVCB consumer behavior out of scope) | covered |
| S23 | DNSSEC RR formats | R4034-001..R4034-005 | V-DNS-RR-DNSKEY-1, V-DNS-RR-RRSIG-1, V-DNS-RR-NSEC-1, V-DNS-RR-DS-1; N-RR-003, N-RR-004 | dns/wire | covered |
| S23 | DNSSEC signature validation | none | none | none | out-of-scope: no validator |
| S24 | DO/CD/AD bit semantics | R4035-001..R4035-003 | V-EDNS-DO-1, V-DNS-CD-1, V-DNS-AD-1 | dns/wire | covered (AD server card not target-mapped) |
| S25 | CONNECT semantics, target, 2xx, close, port policy | HCON-001..HCON-012 | V-HCON-*, N-HCON-*; T-H2-CONNECT | proxy/http/connect | covered |
| S25 | HTTP/1.1 CONNECT wire path | none | none | none | out-of-scope: target is HTTP/2 and HTTP/3 only |
| S26 | HTTP/2 CONNECT stream mapping | H2CON-001..H2CON-013 | V-H2CON-*, N-H2CON-*; T-H2-CONNECT | proxy/http/h2 | covered |
| S27 | HTTP/3 CONNECT stream mapping and codes | H3CON-001..H3CON-013, H3S-001..H3S-003 | V-H3CON-*, V-H3S-*, N-H3CON-*; T-H3-CONNECT | proxy/http/h3 | covered |
| S28 | HTTP/2 Extended CONNECT | HEXT2-001..HEXT2-008 | V-HEXT2-*, N-HEXT2-*; T-H2-EXT-CONNECT | proxy/http/extconnect | covered |
| S29 | HTTP/3 Extended CONNECT | HEXT3-001..HEXT3-004 | V-HEXT3-*, N-HEXT3-*; T-H3-EXT-CONNECT | proxy/http/extconnect | covered |
| S30 | HTTP Datagrams, Capsule Protocol, DATAGRAM capsule | HDG-001..HDG-032 | V-HDG-*, N-HDG-*; T-HDG-CAPSULE | proxy/http/datagram | covered |
| S31 | CONNECT-UDP, Context IDs, UDP tunnel lifetime | CUDP-001..CUDP-043 | V-CUDP-*, N-CUDP-*; T-CUDP, T-CUDP-DNS | proxy/http/udp | covered |
| S31 | HTTP/1.1 Upgrade path for CONNECT-UDP | none | none | none | out-of-scope: HTTP/2 and HTTP/3 only |
| S32 | QUIC DATAGRAM transport | H3DG-001..H3DG-007 | V-H3DG-*, N-H3DG-*; T-H3-DATAGRAM-SETTINGS | proxy/http/datagram | covered |
| S33 | QUIC varints and stream IDs | QVAR-001..QVAR-003 | V-QVAR-1 | proxy/http/uri | covered |
| S34 | CONNECT-UDP-BIND, compression capsules, public addresses | CUL-001..CUL-043 | V-CUL-*, N-CUL-*; T-CUL-WILDCARD, T-CUL-CLOSE | proxy/http/bind | covered |
| S35 | Structured Fields | SF-001..SF-005 | V-SF-*, N-SF-* | proxy/http/fields | covered |
| S36 | Proxy-Status | HPS-001..HPS-004 | V-HPS-1 | proxy/http/fields | covered |
| S37 | URI Template | UT-001..UT-003 | V-UT-1 | proxy/http/uri | covered |

