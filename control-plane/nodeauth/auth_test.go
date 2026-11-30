package nodeauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net/url"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/metadata"
)

type fakeResolver struct { record NodeRecord; err error; calls int }
func (f *fakeResolver) AuthorizeCertificate(_ context.Context, nodeID, serial, fp string) (NodeRecord, error) {
	f.calls++
	if f.err != nil { return NodeRecord{}, f.err }
	if nodeID != f.record.NodeID || serial != f.record.CertificateSerial || fp != f.record.CertificateSHA256 {
		return NodeRecord{}, context.Canceled
	}
	return f.record, nil
}

func fixture(t *testing.T) (context.Context, NodeRecord) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName:"test node CA"}, NotBefore:now.Add(-time.Hour), NotAfter:now.Add(time.Hour), IsCA:true, BasicConstraintsValid:true, KeyUsage:x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil { t.Fatal(err) }
	ca, _ := x509.ParseCertificate(caDER)
	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := "01234567-89ab-cdef-0123-456789abcdef"
	uri, _ := url.Parse("spiffe://nova/node/" + id)
	leafTemplate := &x509.Certificate{SerialNumber:big.NewInt(42), NotBefore:now.Add(-time.Minute), NotAfter:now.Add(time.Hour), KeyUsage:x509.KeyUsageDigitalSignature, ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid:true, URIs:[]*url.URL{uri}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &clientKey.PublicKey, caKey)
	if err != nil { t.Fatal(err) }
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil { t.Fatal(err) }
	fp := sha256.Sum256(leaf.Raw)
	serial := leaf.SerialNumber.Text(16)
	record := NodeRecord{NodeID:id,OrganizationID:"org-1",State:NodeStateActive,CertificateSerial:serial,CertificateSHA256:hex.EncodeToString(fp[:])}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo:credentials.TLSInfo{State:tls.ConnectionState{PeerCertificates:[]*x509.Certificate{leaf},VerifiedChains:[][]*x509.Certificate{{leaf,ca}}}}})
	return ctx, record
}

func TestUnaryInterceptorBindsVerifiedPrincipal(t *testing.T) {
	ctx, record := fixture(t)
	resolver := &fakeResolver{record:record}
	interceptor := UnaryServerInterceptor(resolver)
	_, err := interceptor(ctx, struct{}{}, &grpc.UnaryServerInfo{FullMethod:"/nova.node.v1.NodeControl/Heartbeat"}, func(ctx context.Context, _ any) (any,error) {
		p, ok := PrincipalFromContext(ctx)
		if !ok || p.NodeID != record.NodeID || p.OrganizationID != record.OrganizationID { t.Fatalf("unexpected principal: %+v, %v",p,ok) }
		return "ok",nil
	})
	if err != nil { t.Fatal(err) }
	if resolver.calls != 1 { t.Fatalf("resolver calls=%d",resolver.calls) }
}

func TestRejectsInactiveNode(t *testing.T) {
	ctx, record := fixture(t)
	record.State = NodeStateRevoked
	_, err := UnaryServerInterceptor(&fakeResolver{record:record})(ctx, nil, nil, func(context.Context,any)(any,error){t.Fatal("handler must not run");return nil,nil})
	if status.Code(err) != codes.PermissionDenied { t.Fatalf("got %v, want PermissionDenied",err) }
}

func TestRejectsUnverifiedPeer(t *testing.T) {
	_, err := UnaryServerInterceptor(&fakeResolver{record:NodeRecord{}})(context.Background(), nil, nil, func(context.Context,any)(any,error){t.Fatal("handler must not run");return nil,nil})
	if status.Code(err) != codes.Unauthenticated { t.Fatalf("got %v, want Unauthenticated",err) }
}

func TestRequireMatchingNodeID(t *testing.T) {
	ctx, record := fixture(t)
	resolver := &fakeResolver{record:record}
	_, err := UnaryServerInterceptor(resolver)(ctx,nil,nil,func(ctx context.Context,_ any)(any,error){
		if err:=RequireMatchingNodeID(ctx,record.NodeID); err!=nil { t.Fatal(err) }
		if err:=RequireMatchingNodeID(ctx,"forged-node"); status.Code(err)!=codes.PermissionDenied { t.Fatalf("forged ID got %v",err) }
		if err:=RequireMatchingNodeID(ctx,""); status.Code(err)!=codes.PermissionDenied { t.Fatalf("empty ID got %v",err) }
		return nil,nil
	})
	if err != nil { t.Fatal(err) }
}

type testServerStream struct { ctx context.Context }
func (s *testServerStream) SetHeader(metadata.MD) error { return nil }
func (s *testServerStream) SendHeader(metadata.MD) error { return nil }
func (s *testServerStream) SetTrailer(metadata.MD) {}
func (s *testServerStream) Context() context.Context { return s.ctx }
func (s *testServerStream) SendMsg(any) error { return nil }
func (s *testServerStream) RecvMsg(any) error { return nil }

func TestStreamInterceptorBindsPrincipal(t *testing.T) {
	ctx, record := fixture(t)
	resolver := &fakeResolver{record:record}
	stream := &testServerStream{ctx:ctx}
	err := StreamServerInterceptor(resolver)(nil, stream, &grpc.StreamServerInfo{FullMethod:"/nova.node.v1.NodeControl/Connect"}, func(_ any, wrapped grpc.ServerStream) error {
		p, ok := PrincipalFromContext(wrapped.Context())
		if !ok || p.NodeID != record.NodeID || p.OrganizationID != record.OrganizationID { t.Fatalf("unexpected stream principal: %+v, %v",p,ok) }
		return nil
	})
	if err != nil { t.Fatal(err) }
}

func TestTLSConfigRequiresDedicatedRootsAndTLS13(t *testing.T) {
	ctx, _ := fixture(t)
	p, _ := peer.FromContext(ctx)
	state := p.AuthInfo.(credentials.TLSInfo).State
	roots := x509.NewCertPool()
	roots.AddCert(state.VerifiedChains[0][1])
	key, err := ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
	if err != nil { t.Fatal(err) }
	serverCert := tls.Certificate{Certificate:[][]byte{[]byte("test-der")},PrivateKey:key}
	if _, err := TLSConfig(serverCert,x509.NewCertPool()); err == nil { t.Fatal("expected empty node CA trust pool rejection") }
	cfg, err := TLSConfig(serverCert,roots)
	if err != nil { t.Fatal(err) }
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 || cfg.ClientAuth != tls.RequireAndVerifyClientCert { t.Fatalf("unexpected TLS policy: %+v",cfg) }
	if len(cfg.NextProtos)!=1 || cfg.NextProtos[0]!="h2" { t.Fatalf("unexpected ALPN: %v",cfg.NextProtos) }
}

type recordingSessions struct {
	ctx context.Context
	unregistered int
	nodeID string
	serial string
}
func (s *recordingSessions) Register(parent context.Context,nodeID,serial string)(context.Context,func(),error) {
	s.nodeID=nodeID; s.serial=serial
	ctx,cancel:=context.WithCancel(parent)
	s.ctx=ctx
	return ctx,func(){cancel();s.unregistered++},nil
}

func TestStreamInterceptorRegistersAuthenticatedSessionAndUnregisters(t *testing.T) {
	ctx,record:=fixture(t)
	resolver:=&fakeResolver{record:record}
	sessions:=&recordingSessions{}
	stream:=&testServerStream{ctx:ctx}
	called:=false
	err:=StreamServerInterceptorWithSessions(resolver,sessions)(nil,stream,&grpc.StreamServerInfo{FullMethod:"/nova.node.v1.NodeControl/Connect"},func(_ any,wrapped grpc.ServerStream)error{
		called=true
		p,ok:=PrincipalFromContext(wrapped.Context())
		if !ok || p.NodeID!=record.NodeID || p.CertificateSerial!=record.CertificateSerial { t.Fatalf("wrong principal: %+v, %v",p,ok) }
		if sessions.nodeID!=record.NodeID || sessions.serial!=record.CertificateSerial { t.Fatalf("registry received untrusted identity: %q %q",sessions.nodeID,sessions.serial) }
		select { case <-wrapped.Context().Done(): t.Fatal("session unexpectedly cancelled"); default: }
		return nil
	})
	if err!=nil { t.Fatal(err) }
	if !called { t.Fatal("stream handler was not called") }
	if sessions.unregistered!=1 { t.Fatalf("unregister count=%d, want 1",sessions.unregistered) }
	select { case <-sessions.ctx.Done(): default: t.Fatal("session context not cancelled during unregister") }
}

func TestStreamInterceptorFailsClosedWhenSessionRegistrationFails(t *testing.T) {
	ctx,record:=fixture(t)
	broken:=sessionRegistrarFunc(func(context.Context,string,string)(context.Context,func(),error){return nil,nil,context.DeadlineExceeded})
	called:=false
	err:=StreamServerInterceptorWithSessions(&fakeResolver{record:record},broken)(nil,&testServerStream{ctx:ctx},nil,func(any,grpc.ServerStream)error{called=true;return nil})
	if status.Code(err)!=codes.Unavailable { t.Fatalf("got %v, want Unavailable",err) }
	if called { t.Fatal("handler ran despite failed session registration") }
}
type sessionRegistrarFunc func(context.Context,string,string)(context.Context,func(),error)
func (f sessionRegistrarFunc) Register(ctx context.Context,nodeID,serial string)(context.Context,func(),error){return f(ctx,nodeID,serial)}

type changingResolver struct { first,second NodeRecord; calls int }
func (r *changingResolver) AuthorizeCertificate(_ context.Context,nodeID,serial,fp string)(NodeRecord,error){
	r.calls++
	if r.calls==1 { return r.first,nil }
	return r.second,nil
}
func TestStreamInterceptorRechecksAuthorizationAfterRegistration(t *testing.T){
	ctx,record:=fixture(t)
	revoked:=record
	revoked.State=NodeStateRevoked
	resolver:=&changingResolver{first:record,second:revoked}
	sessions:=&recordingSessions{}
	called:=false
	err:=StreamServerInterceptorWithSessions(resolver,sessions)(nil,&testServerStream{ctx:ctx},nil,func(any,grpc.ServerStream)error{called=true;return nil})
	if status.Code(err)!=codes.Unauthenticated {t.Fatalf("got %v, want Unauthenticated",err)}
	if called {t.Fatal("handler ran after authorization changed")}
	if sessions.unregistered!=1 {t.Fatalf("session cleanup count=%d, want 1",sessions.unregistered)}
	if resolver.calls!=2 {t.Fatalf("authorization lookups=%d, want 2",resolver.calls)}
}
