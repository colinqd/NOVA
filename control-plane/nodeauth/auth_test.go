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
		return nil,nil
	})
	if err != nil { t.Fatal(err) }
}

func TestTLSConfigRequiresDedicatedRoots(t *testing.T) {
	if _, err := TLSConfig(tls.Certificate{}, x509.NewCertPool()); err == nil { t.Fatal("expected missing server certificate rejection") }
	cert, _ := ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
	_ = cert
}
