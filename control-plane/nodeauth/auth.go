// Package nodeauth authenticates NOVA infrastructure nodes on gRPC connections.
// TLS proves possession of a node key; the resolver checks current lifecycle and
// certificate authorization state before any RPC handler is invoked.
package nodeauth

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/colinqd/NOVA/control-plane/nodeca"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	NodeStateActive    = "active"
	NodeStatePending   = "pending"
	NodeStateSuspended = "suspended"
	NodeStateRevoked   = "revoked"
)

// NodeRecord is the authoritative node lifecycle record returned by storage.
// Certificate authorization (serial + fingerprint) must be checked against
// the node certificate registry, including bounded rotation overlap.
type NodeRecord struct {
	NodeID              string
	OrganizationID      string
	State               string
	CertificateSerial   string
	CertificateSHA256   string
}

// Resolver must perform an authoritative lookup for this exact certificate.
// Implementations must not trust organization IDs supplied by the RPC caller.
type Resolver interface {
	AuthorizeCertificate(ctx context.Context, nodeID, serial, fingerprintSHA256 string) (NodeRecord, error)
}

type resolverKey struct{}

type NodePrincipal struct {
	NodeID         string
	OrganizationID string
	CertificateSerial string
	CertificateSHA256 string
}

func PrincipalFromContext(ctx context.Context) (NodePrincipal, bool) {
	p, ok := ctx.Value(resolverKey{}).(NodePrincipal)
	return p, ok
}

// TLSConfig requires TLS 1.3 and a verified client certificate from the
// dedicated node CA trust bundle. Pass roots containing only approved node
// issuing CAs, not the device/user certificate authorities.
func TLSConfig(serverCertificate tls.Certificate, nodeRoots *x509.CertPool) (*tls.Config, error) {
	if len(serverCertificate.Certificate) == 0 || serverCertificate.PrivateKey == nil {
		return nil, errors.New("nodeauth: server certificate and private key are required")
	}
	if nodeRoots == nil || len(nodeRoots.Subjects()) == 0 {
		return nil, errors.New("nodeauth: dedicated node CA trust pool is required")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCertificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    nodeRoots,
		NextProtos:   []string{"h2"},
	}, nil
}

func authenticate(ctx context.Context, resolver Resolver) (NodePrincipal, error) {
	if resolver == nil {
		return NodePrincipal{}, status.Error(codes.Internal, "node authentication is not configured")
	}
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return NodePrincipal{}, status.Error(codes.Unauthenticated, "verified node TLS identity required")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return NodePrincipal{}, status.Error(codes.Unauthenticated, "verified node TLS identity required")
	}
	state := tlsInfo.State
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return NodePrincipal{}, status.Error(codes.Unauthenticated, "verified node certificate chain required")
	}
	leaf := state.PeerCertificates[0]
	nodeID, err := nodeca.NodeIDFromCertificate(leaf)
	if err != nil {
		return NodePrincipal{}, status.Error(codes.Unauthenticated, "invalid node certificate profile")
	}
	fingerprint := sha256.Sum256(leaf.Raw)
	fingerprintHex := hex.EncodeToString(fingerprint[:])
	serial := strings.ToLower(leaf.SerialNumber.Text(16))

	record, err := resolver.AuthorizeCertificate(ctx, nodeID, serial, fingerprintHex)
	if err != nil {
		return NodePrincipal{}, status.Error(codes.Unauthenticated, "node certificate is not authorized")
	}
	if record.NodeID != nodeID || record.State != NodeStateActive ||
		strings.TrimSpace(record.OrganizationID) == "" ||
		!strings.EqualFold(record.CertificateSerial, serial) ||
		!strings.EqualFold(record.CertificateSHA256, fingerprintHex) {
		return NodePrincipal{}, status.Error(codes.PermissionDenied, "node is not active or certificate is not registered")
	}
	return NodePrincipal{
		NodeID: nodeID, OrganizationID: record.OrganizationID,
		CertificateSerial: serial, CertificateSHA256: fingerprintHex,
	}, nil
}

func UnaryServerInterceptor(resolver Resolver) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		principal, err := authenticate(ctx, resolver)
		if err != nil { return nil, err }
		return handler(context.WithValue(ctx, resolverKey{}, principal), req)
	}
}

type principalServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *principalServerStream) Context() context.Context { return s.ctx }

// SessionRegistrar binds an authenticated stream to a process-local lifecycle
// registry. Implementations must cancel the returned context when the node or
// exact certificate is revoked/suspended.
type SessionRegistrar interface {
	Register(parent context.Context, nodeID, certificateSerial string) (context.Context, func(), error)
}

// StreamServerInterceptor preserves the original authentication-only behavior.
// Use StreamServerInterceptorWithSessions in servers that enable revocation fan-out.
func StreamServerInterceptor(resolver Resolver) grpc.StreamServerInterceptor {
	return StreamServerInterceptorWithSessions(resolver, nil)
}

// StreamServerInterceptorWithSessions authenticates the peer certificate,
// registers the stream using only the verified NodePrincipal, and guarantees
// unregister on every handler exit. Registration failure is fail-closed.
func StreamServerInterceptorWithSessions(resolver Resolver, sessions SessionRegistrar) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		principal, err := authenticate(stream.Context(), resolver)
		if err != nil { return err }
		principalCtx := context.WithValue(stream.Context(), resolverKey{}, principal)
		streamCtx := principalCtx
		unregister := func() {}
		if sessions != nil {
			streamCtx, unregister, err = sessions.Register(principalCtx, principal.NodeID, principal.CertificateSerial)
			if err != nil {
				return status.Error(codes.Unavailable, "node session registration unavailable")
			}
			defer unregister()
			// Close the authenticate/register race: a revocation may commit after
			// the first lookup but before this session enters the local registry.
			// Re-check after registration; a later revocation will now find this
			// session and cancel it through the event consumer.
			confirmed, confirmErr := authenticate(streamCtx, resolver)
			if confirmErr != nil || confirmed != principal {
				return status.Error(codes.Unauthenticated, "node authorization changed during stream setup")
			}
		}
		wrapped := &principalServerStream{ServerStream: stream, ctx: streamCtx}
		return handler(srv, wrapped)
	}
}

// RequireMatchingNodeID is for legacy protobuf messages that still carry
// node_id fields. The authenticated principal remains authoritative.
func RequireMatchingNodeID(ctx context.Context, claimedNodeID string) error {
	principal, ok := PrincipalFromContext(ctx)
	if !ok { return status.Error(codes.Unauthenticated, "authenticated node principal required") }
	if claimedNodeID != principal.NodeID {
		return status.Error(codes.PermissionDenied, "claimed node identity does not match authenticated principal")
	}
	return nil
}
