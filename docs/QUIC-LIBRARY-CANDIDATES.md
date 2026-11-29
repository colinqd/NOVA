# QUIC Library Candidates

Evaluation shortlist only; no final library selection has been made.

| Candidate | Language / integration | Evaluate | Risks to verify |
|---|---|---|---|
| Quinn | Rust | QUIC v1, streams, DATAGRAM, async ecosystem | API stability, platform behavior, HTTP/3 integration maturity |
| h3 / h3-quinn | Rust | HTTP/3 and MASQUE extension feasibility | Extension coverage, API churn, interoperability and production usage |
| quiche | Rust/C | QUIC and HTTP/3 reference comparison | MASQUE feature coverage, FFI/build burden and licensing |
| MsQuic | C API | Windows and cross-platform performance option | Rust bindings, packaging, platform consistency and footprint |

Selection criteria:
1. QUIC v1 and TLS 1.3 compliance.
2. HTTP/3 interoperability and required MASQUE extensions.
3. QUIC DATAGRAM negotiation and maximum datagram behavior.
4. Android/iOS/Windows/macOS/Linux support.
5. API maturity, maintenance, CVE response and license.
6. Cancellation, backpressure, observability and resource controls.

Pin exact releases before testing. QUIC DATAGRAM support does not imply CONNECT-UDP or CONNECT-IP support.
