# NOVA node mTLS authentication middleware

This package is the gRPC authentication boundary for infrastructure nodes.

## Contract
- The gRPC server must use TLSConfig with a dedicated node-only CA trust pool.
- TLS 1.3 and RequireAndVerifyClientCert are mandatory; anonymous and unverified clients are rejected.
- Unary and streaming interceptors require a verified TLS peer chain, validate the strict node certificate profile, and call Resolver.AuthorizeCertificate for the exact node ID, certificate serial and SHA-256 fingerprint.
- Resolver implementations must read authoritative node lifecycle and certificate-registry state. Only active nodes with a currently registered certificate may connect.
- Organization ID is returned by the resolver, never accepted from gRPC metadata or request fields.
- Handlers use PrincipalFromContext. Legacy protobuf node_id fields must be checked with RequireMatchingNodeID.
- Stream interceptors bind the same principal to the stream context for the full RPC.
- `StreamServerInterceptorWithSessions` registers the authenticated stream, rechecks authorization after registration to close the revoke/register race, and unregisters on handler exit.
- For active-session revocation, register `StreamServerInterceptorWithSessions(resolver, registry)` on every node-facing gRPC server. It registers only the authenticated Node ID and certificate serial, passes the registry's cancellable context to the handler, and unregisters on handler exit. Registration failures reject the RPC with `Unavailable`.

## Integration requirements
The caller must register both interceptors on the gRPC server and provide a database-backed Resolver. The resolver must support bounded certificate rotation overlap and reject revoked serials immediately. This module intentionally contains no database driver, schema, listener, enrollment endpoint, or production CA key.

## Validation
Run go test -race ./... and go vet ./... from this directory.
