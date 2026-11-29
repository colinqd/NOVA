# QUIC Device mTLS Reference PoC

This isolated module tests device-scoped X.509 mutual TLS during the QUIC initial TLS 1.3 handshake. It is not production authentication or a CA service.

## Run

```sh
go mod tidy
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
```

## Identity profile under test

The client certificate must contain exactly one URI SAN:

`spiffe://device.nova/tenant/{tenant-id}/device/{device-id}`

The SAN carries pseudonymous identifiers only. The server must wait for quic-go's HandshakeComplete signal before treating the accepted connection as authenticated; Listener.Accept alone is not an authentication boundary. The server validates the certificate chain, validity and client-auth EKU through Go TLS, then checks device status and tenant binding against a server-side registry. Tenant identity is not accepted from HTTP headers or client-supplied metadata.

## What this proves

- QUIC handshake rejects missing, untrusted and expired client certificates.
- Registry validation rejects revoked, unknown and tenant-mismatched devices.
- A client key behind Go's crypto.Signer interface can sign the handshake without exposing private-key bytes to the QUIC application.
- 0-RTT is explicitly disabled.

## What it does not prove

- No actual Android Keystore/StrongBox, Apple Secure Enclave/Keychain, Windows CNG/TPM or Linux TPM2/PKCS#11 hardware integration has been exercised.
- A test crypto.Signer wrapper is not evidence of non-exportable hardware key support in every platform TLS provider.
- Registry lookup is in-memory and synchronous; production revocation distribution, freshness gates and session draining are not implemented.
- The URI SAN profile and trust hierarchy remain proposed and require security review.
- No production certificate issuance, renewal, rotation, OIDC enrollment or tenant entitlement integration is present.

QUIC does not support TLS post-handshake client authentication. Authentication is required during the initial handshake. Do not enable 0-RTT until replay-sensitive authorization and resumption state are designed and reviewed.
