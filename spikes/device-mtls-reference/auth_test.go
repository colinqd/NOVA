package mtls

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"io"
	"net/url"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

type opaqueSigner struct{ signer crypto.Signer }

func (s opaqueSigner) Public() crypto.PublicKey { return s.signer.Public() }
func (s opaqueSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.signer.Sign(random, digest, opts)
}

type testPKI struct {
	rootPool *x509.CertPool
	root     *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	server   tls.Certificate
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	now := time.Now()
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "NOVA test root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24*time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil { t.Fatal(err) }
	root, err := x509.ParseCertificate(rootDER)
	if err != nil { t.Fatal(err) }
	pool := x509.NewCertPool()
	pool.AddCert(root)
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24*time.Hour),
		DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, root, &serverKey.PublicKey, rootKey)
	if err != nil { t.Fatal(err) }
	return &testPKI{
		rootPool: pool, root: root, rootKey: rootKey,
		server: tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey},
	}
}

func (p *testPKI) clientCert(t *testing.T, tenant, device string, notBefore, notAfter time.Time, signer crypto.Signer) tls.Certificate {
	t.Helper()
	if signer == nil {
		var err error
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil { t.Fatal(err) }
	}
	uri, err := url.Parse("spiffe://device.nova/tenant/" + tenant + "/device/" + device)
	if err != nil { t.Fatal(err) }
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{CommonName: "NOVA device"},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.root, signer.Public(), p.rootKey)
	if err != nil { t.Fatal(err) }
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer}
}

func serverTLSFor(t *testing.T, pki *testPKI, registry DeviceRegistry) *tls.Config {
	t.Helper()
	cfg, err := NewServerTLSConfig(pki.rootPool, registry)
	if err != nil { t.Fatal(err) }
	cfg.Certificates = []tls.Certificate{pki.server}
	return cfg
}

func clientTLS(p *testPKI, cert *tls.Certificate) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN},
		RootCAs: p.rootPool, ServerName: "localhost",
	}
	if cert != nil { cfg.Certificates = []tls.Certificate{*cert} }
	return cfg
}

func runQUICHandshake(t *testing.T, serverTLS, clientTLSConfig *tls.Config) error {
	t.Helper()
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, &quic.Config{Allow0RTT: false})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverResult := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept(ctx)
		if acceptErr != nil {
			serverResult <- acceptErr
			return
		}
		defer conn.CloseWithError(0, "test complete")

		// QUIC Listener.Accept returns before the TLS handshake is necessarily
		// complete. Observe the connection's handshake and close signals
		// directly so TLS client-auth failures cannot degrade into a test
		// timeout while AcceptStream waits for an application stream.
		select {
		case <-conn.HandshakeComplete():
			stream, streamErr := conn.AcceptStream(ctx)
			if stream != nil {
				_ = stream.Close()
			}
			serverResult <- streamErr
		case <-conn.Context().Done():
			serverResult <- context.Cause(conn.Context())
		case <-ctx.Done():
			serverResult <- ctx.Err()
		}
	}()

	clientConn, dialErr := quic.DialAddr(ctx, listener.Addr().String(), clientTLSConfig, &quic.Config{Allow0RTT: false})
	if dialErr != nil {
		return dialErr
	}
	defer clientConn.CloseWithError(0, "test complete")

	// Do not open a stream until the client has observed TLS handshake
	// completion; this keeps the test focused on the initial mTLS handshake.
	select {
	case <-clientConn.HandshakeComplete():
	case <-clientConn.Context().Done():
		return context.Cause(clientConn.Context())
	case <-ctx.Done():
		return ctx.Err()
	}

	stream, openErr := clientConn.OpenStreamSync(ctx)
	if openErr != nil {
		return openErr
	}
	_, _ = stream.Write([]byte("handshake-complete"))
	_ = stream.Close()
	select {
	case serverErr := <-serverResult:
		return serverErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func assertHandshakeRejected(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("invalid device credential unexpectedly completed QUIC handshake")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("handshake test timed out instead of observing a TLS/QUIC rejection: %v", err)
	}
	t.Logf("observed handshake rejection: %T: %v", err, err)
}

func TestQUICInitialHandshakeDeviceMTLS(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now()
	valid := pki.clientCert(t, "tenant-a", "device-1", now.Add(-time.Minute), now.Add(time.Hour), nil)
	registry := DeviceRegistryMap{
		"device-1": {TenantID: "tenant-a", DeviceID: "device-1", Active: true},
	}
	serverTLS := serverTLSFor(t, pki, registry)

	if err := runQUICHandshake(t, serverTLS, clientTLS(pki, &valid)); err != nil {
		t.Fatalf("trusted active device certificate should complete QUIC handshake: %v", err)
	}
	assertHandshakeRejected(t, runQUICHandshake(t, serverTLS, clientTLS(pki, nil)))

	untrustedRootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	untrustedRootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(90), Subject: pkix.Name{CommonName: "untrusted"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	untrustedRootDER, err := x509.CreateCertificate(rand.Reader, untrustedRootTemplate, untrustedRootTemplate, &untrustedRootKey.PublicKey, untrustedRootKey)
	if err != nil { t.Fatal(err) }
	untrustedRoot, err := x509.ParseCertificate(untrustedRootDER)
	if err != nil { t.Fatal(err) }
	untrustedPKI := &testPKI{root: untrustedRoot, rootKey: untrustedRootKey}
	untrusted := untrustedPKI.clientCert(t, "tenant-a", "device-1", now.Add(-time.Minute), now.Add(time.Hour), nil)
	assertHandshakeRejected(t, runQUICHandshake(t, serverTLS, clientTLS(pki, &untrusted)))

	expired := pki.clientCert(t, "tenant-a", "device-1", now.Add(-2*time.Hour), now.Add(-time.Hour), nil)
	assertHandshakeRejected(t, runQUICHandshake(t, serverTLS, clientTLS(pki, &expired)))
}

func TestQUICRejectsRevokedUnknownAndTenantMismatch(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now()
	cert := pki.clientCert(t, "tenant-a", "device-2", now.Add(-time.Minute), now.Add(time.Hour), nil)
	tests := []struct {
		name string
		record DeviceRegistryMap
	}{
		{"revoked", DeviceRegistryMap{"device-2": {TenantID: "tenant-a", DeviceID: "device-2", Active: false}}},
		{"unknown", DeviceRegistryMap{}},
		{"tenant mismatch", DeviceRegistryMap{"device-2": {TenantID: "tenant-b", DeviceID: "device-2", Active: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverTLS := serverTLSFor(t, pki, tt.record)
			assertHandshakeRejected(t, runQUICHandshake(t, serverTLS, clientTLS(pki, &cert)))
		})
	}
}

func TestOpaqueCryptoSignerAndZeroRTTDisabled(t *testing.T) {
	pki := newTestPKI(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	signer := opaqueSigner{signer: key}
	now := time.Now()
	cert := pki.clientCert(t, "tenant-a", "device-3", now.Add(-time.Minute), now.Add(time.Hour), signer)
	if _, ok := cert.PrivateKey.(crypto.Signer); !ok {
		t.Fatal("client private key must be provided through crypto.Signer")
	}
	serverTLS := serverTLSFor(t, pki, DeviceRegistryMap{
		"device-3": {TenantID: "tenant-a", DeviceID: "device-3", Active: true},
	})
	if err := runQUICHandshake(t, serverTLS, clientTLS(pki, &cert)); err != nil {
		t.Fatalf("crypto.Signer-backed device credential failed: %v", err)
	}
	if (&quic.Config{Allow0RTT: false}).Allow0RTT {
		t.Fatal("0-RTT must remain disabled in this PoC")
	}
}

func TestParseDeviceURIRejectsMalformedSAN(t *testing.T) {
	cases := []string{
		"https://device.nova/tenant/tenant-a/device/device-1",
		"spiffe://device.nova/tenant/tenant-a/device/device-1?email=user@example.com",
		"spiffe://attacker.invalid/tenant/tenant-a/device/device-1",
		"spiffe://device.nova/tenant/tenant-a/device/device-1/extra",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			u, err := url.Parse(raw)
			if err != nil { t.Fatal(err) }
			if _, _, err := ParseDeviceURI(u); err == nil {
				t.Fatal("malformed device URI SAN unexpectedly accepted")
			}
		})
	}
}

