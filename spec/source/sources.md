# Source inventory

All sources are local RFC texts under `doc/`; the repository copy is the versioned source. Each
row states the authority domain, the evidence kind used, and the locator prefix for cards.

| ID | Type | RFC | Date | Locator | Authorizes | Evidence | Confidence |
|---|---|---|---|---|---|---|---|
| S1 | rfc | RFC 1928, SOCKS Protocol Version 5 | 1996-03 | `doc/rfc1928.txt` | SOCKS5 method negotiation, request, reply, CONNECT/BIND/UDP ASSOCIATE, UDP header/fragmentation | quote, section diagram | fact |
| S2 | rfc | RFC 1929, Username/Password Authentication for SOCKS V5 | 1996-03 | `doc/rfc1929.txt` | SOCKS5 username/password subnegotiation | quote, section diagram | fact |
| S3 | rfc | RFC 1035, Domain Names — Implementation and Specification | 1987-11 | `doc/rfc1035.txt` | DNS message format, name encoding, RR formats, UDP/TCP transport, resolver behavior | quote, section diagram, table | fact |
| S4 | rfc | RFC 1034, Domain Names — Concepts and Facilities | 1987-11 | `doc/rfc1034.txt` | DNS alias/CNAME processing algorithm | quote | fact |
| S5 | rfc | RFC 2181, Clarifications to the DNS Specification | 1997-07 | `doc/rfc2181.txt` | RRSet TTL equality, TTL range, CNAME exclusivity, TC bit | quote | fact |
| S6 | rfc | RFC 2308, Negative Caching of DNS Queries (NCACHE) | 1998-03 | `doc/rfc2308.txt` | negative answer caching keys, SOA MINIMUM TTL, negative cache limits | quote | fact |
| S7 | rfc | RFC 3596, DNS Extensions to Support IP Version 6 | 2003-10 | `doc/rfc3596.txt` | AAAA type and data format | quote, type value | fact |
| S8 | rfc | RFC 7766, DNS Transport over TCP — Implementation Requirements | 2016-03 | `doc/rfc7766.txt` | DNS-over-TCP selection, reuse, pipelining, ordering, length field, teardown; updates S3 §4.2.2 | quote | fact |
| S9 | rfc | RFC 7858, Specification for DNS over Transport Layer Security (TLS) | 2016-05 | `doc/rfc7858.txt` | DoT session, framing, reuse, opportunistic/key-pinned profiles | quote | fact |
| S10 | rfc | RFC 8310, Usage Profiles for DNS over TLS and DNS over DTLS | 2018-03 | `doc/rfc8310.txt` | Strict/Opportunistic profiles, authentication, (D)TLS profile; updates S9 | quote | fact |
| S11 | rfc | RFC 8484, DNS Queries over HTTPS (DoH) | 2018-10 | `doc/rfc8484.txt` | DoH URI selection, HTTP exchange, media type, cache interaction | quote, section diagram | fact |
| S12 | rfc | RFC 9250, DNS over Dedicated QUIC Connections | 2021-09 | `doc/rfc9250.txt` | DoQ connection, stream mapping, message IDs, error codes, implementation requirements | quote, table | fact |
| S13 | rfc | RFC 6891, Extension Mechanisms for DNS (EDNS(0)) | 2013-04 | `doc/rfc6891.txt` | OPT pseudo-RR, extended RCODE, payload size, option encoding | quote, section diagram | fact |
| S14 | rfc | RFC 5001, DNS Name Server Identifier (NSID) Option | 2007-08 | `doc/rfc5001.txt` | NSID option code and payload rules | quote | fact |
| S15 | rfc | RFC 7871, Client Subnet in DNS Queries | 2016-05 | `doc/rfc7871.txt` | ECS option format and field rules | quote, section diagram | fact |
| S16 | rfc | RFC 7873, Domain Name System (DNS) Cookies | 2016-05 | `doc/rfc7873.txt` | COOKIE option lengths and field rules | quote, section diagram | fact |
| S17 | rfc | RFC 7314, Extension Mechanisms for DNS (EDNS) EXPIRE Option | 2014-07 | `doc/rfc7314.txt` | EXPIRE option code and query/response format | quote | fact |
| S18 | rfc | RFC 7830, The EDNS(0) Padding Option | 2016-05 | `doc/rfc7830.txt` | Padding option code, length, and value rules | quote, section diagram | fact |
| S19 | rfc | RFC 2782, A DNS RR for specifying the location of services (DNS SRV) | 2000-02 | `doc/rfc2782.txt` | SRV RDATA, priority/weight/port/target rules | quote | fact |
| S20 | rfc | RFC 3403, Dynamic Delegation Discovery System (DDDS) Part Three: The Domain Name System (DNS) Database | 2002-10 | `doc/rfc3403.txt` | NAPTR RDATA and field rules | quote, section diagram | fact |
| S21 | rfc | RFC 8659, DNS Certification Authority Authorization (CAA) Resource Record | 2019-11 | `doc/rfc8659.txt` | CAA RDATA, flags, tag/value rules; obsoletes RFC 6844 | quote, section diagram | fact |
| S22 | rfc | RFC 9460, Service Binding and Parameter Specification via the DNS (SVCB and HTTPS Resource Records) | 2023-11 | `doc/rfc9460.txt` | SVCB/HTTPS RDATA, SvcParams, AliasMode/ServiceMode | quote, test vectors | fact |
| S23 | rfc | RFC 4034, Resource Records for the DNS Security Extensions | 2005-03 | `doc/rfc4034.txt` | DNSKEY/RRSIG/NSEC/DS RDATA and type bit maps | quote, section diagram | fact |
| S24 | rfc | RFC 4035, Protocol Modifications for the DNS Security Extensions | 2005-03 | `doc/rfc4035.txt` | DO/CD/AD bit semantics | quote | fact |
| S25 | rfc | RFC 9110, HTTP Semantics | 2022-06 | `doc/rfc9110.txt` | CONNECT tunnel semantics, request target, 2xx switching, tunnel close, port restrictions, proxy authentication | quote | fact |
| S26 | rfc | RFC 9113, HTTP/2 | 2022-06 | `doc/rfc9113.txt` | HTTP/2 CONNECT stream mapping, pseudo-headers, DATA/FIN mapping, CONNECT_ERROR | quote, section diagram | fact |
| S27 | rfc | RFC 9114, HTTP/3 | 2022-06 | `doc/rfc9114.txt` | HTTP/3 CONNECT stream mapping, pseudo-headers, frame rules, H3_CONNECT_ERROR and related error codes | quote, section diagram | fact |
| S28 | rfc | RFC 8441, Bootstrapping WebSockets with HTTP/2 | 2018-09 | `doc/rfc8441.txt` | HTTP/2 Extended CONNECT, :protocol, SETTINGS_ENABLE_CONNECT_PROTOCOL | quote | fact |
| S29 | rfc | RFC 9220, Bootstrapping WebSockets with HTTP/3 | 2022-06 | `doc/rfc9220.txt` | HTTP/3 Extended CONNECT adaptation of RFC 8441, setting 0x08, unknown :protocol response | quote | fact |
| S30 | rfc | RFC 9297, HTTP Datagrams and the Capsule Protocol | 2022-08 | `doc/rfc9297.txt` | HTTP Datagrams, HTTP/3 Datagram format, SETTINGS_H3_DATAGRAM, H3_DATAGRAM_ERROR, Capsule Protocol, DATAGRAM capsule, Capsule-Protocol | quote, section diagram | fact |
| S31 | rfc | RFC 9298, Proxying UDP in HTTP | 2022-08 | `doc/rfc9298.txt` | connect-udp upgrade token, URI Template variables, Extended CONNECT request/response, Context IDs, UDP proxying datagram format | quote, section diagram | fact |
| S32 | rfc | RFC 9221, An Unreliable Datagram Extension to QUIC | 2022-03 | `doc/rfc9221.txt` | max_datagram_frame_size, DATAGRAM frame types, transport limits | quote, section diagram | fact |
| S33 | rfc | RFC 9000, QUIC: A UDP-Based Multiplexed and Secure Transport | 2021-05 | `doc/rfc9000.txt` | QUIC variable-length integer encoding, stream ID width and reuse | quote, table | fact |
| S34 | draft | draft-ietf-masque-connect-udp-listen-16, Proxying Bound UDP in HTTP | 2026-08 | `doc/draft-ietf-masque-connect-udp-listen-16.txt` | bound UDP proxying, Connect-UDP-Bind, Proxy-Public-Address, COMPRESSION_ASSIGN/ACK/CLOSE, uncompressed and compressed datagrams | quote, section diagram | fact |
| S35 | rfc | RFC 9651, Structured Field Values for HTTP | 2024-09 | `doc/rfc9651.txt` | List, Item, Boolean Structured Field syntax and parsing rules; obsoletes RFC 8941 | quote | fact |
| S36 | rfc | RFC 9209, The Proxy-Status HTTP Response Header Field | 2022-06 | `doc/rfc9209.txt` | Proxy-Status response field, parameters, dns_error proxy error type | quote | fact |
| S37 | rfc | RFC 6570, URI Template | 2012-03 | `doc/rfc6570.txt` | URI Template syntax, levels, expression expansion, undefined variables | quote, table | fact |

## Source notes

- `doc/rfc9460.txt` was fetched from `https://www.rfc-editor.org/rfc/rfc9460.txt` on 2026-11-21
  because the local corpus lacked it while `internal/dnswire/caa_record.go` cites RFC 9460 for the
  HTTPS RR. SHA-256: `0741d5743b7b4cd54762e53633b597e442b3d8299b80a9d5f2acec6d9beae433`.
- `DNS_RFC_INDEX.md` maps the HTTPS RR to RFC 9462. RFC 9462 is Discovery of Designated Resolvers
  (DDR), not the SVCB/HTTPS RDATA format. S22 is the authority for the RR format.
- `internal/dnswire/caa_record.go` cites RFC 6844. RFC 6844 is obsolete; S21 (RFC 8659) is used.
- RFC 1035 uses lowercase normative words in many places. Cards preserve the class actually stated
  (`must`, `should`, `may`) and do not promote lowercase prose to a higher class.
- RFC 4035 is used only for the DO/CD/AD bit meanings. DNSSEC validation is out of scope.

## Extension source notes

- The S25-S37 texts were fetched from the RFC Editor and IETF archive on 2026-11-21. The repository copy is
  the versioned source.
- S29 (RFC 9220) is **Bootstrapping WebSockets with HTTP/3**; it is the HTTP/3 adaptation of the RFC 8441
  Extended CONNECT mechanism. It is not a generic TCP CONNECT specification.
- Generic CONNECT authority is split by version: S25 §9.3.6 for semantics, S26 §8.5 for HTTP/2, and
  S27 §4.4 for HTTP/3. Extended CONNECT authority is S28 for HTTP/2 and S29 for HTTP/3.
- S34 is a version-pinned Internet-Draft (`-16`, 24 August 2026), not an RFC. Its `Connect-UDP-Bind`,
  `Proxy-Public-Address`, and compression capsule rules are normative only for that revision.
- S35 obsoletes RFC 8941. The draft-16 fields use Boolean Structured Fields and List Structured Fields,
  so S35 is the authority rather than RFC 8941.
- S31 is limited to the HTTP/2 and HTTP/3 Extended CONNECT path. The RFC 9298 HTTP/1.1 Upgrade path is
  out of scope for the target and is recorded in `README.md`.
- SHA-256 of the added files:
  `rfc9110.txt` `21c1cdce6ab0e5509b04d84a28000836c7a087cf786efe6f04877ebfff47232a`;
  `rfc9113.txt` `a00ef91b64e111a282e77ec66980f5242e77c0bb5e33e0927e3b6757080506de`;
  `rfc9114.txt` `6b84555c88eeebcf5d2b2e1d9d7b58630abc97ab877b2cf62dee4cd635db34e4`;
  `rfc8441.txt` `209ea84eae8866098587726a9a78e3d513539afe71fd4fd7cbcffe133a83d535`;
  `rfc9220.txt` `4bac5e1368db199468345dbd2d31ebb4abb7509732b1ae08108cc4860e8967db`;
  `rfc9297.txt` `c60346e6e48a63c8ca80b361467c81c9e764e1bb9f2c29535697ac255bd037b5`;
  `rfc9298.txt` `8f3482d43c39d304458b4ceda39db93ab96a609e2361bceadf93787a742ce08a`;
  `rfc9221.txt` `ee8c04c5228fd120030ba7a8f6725c2ca609da107ad2ba8c44fdd44f73edb3b4`;
  `rfc9000.txt` `f88aae47f8b18e102024916e975e919201d8dde689cba79b01079eaedd402e22`;
  `rfc9209.txt` `f8fad90cdc25954dd7419bd8b5f67620252706dade2f5e08a63f4083406f9da1`;
  `rfc9651.txt` `fe27f2ec8819911afbe4bd11f6fcb947580da4c49e5423a1fff960e252ced26d`;
  `rfc6570.txt` `c7b8c79f432821e867fafb1127080545202994c156405ae89cbae42ec0c66810`;
  `draft-ietf-masque-connect-udp-listen-16.txt` `e07e4e2183e87f5aabfcba4901d7cb2b18868d99753ed0bc670d45cd1a89a399`.

