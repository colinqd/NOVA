package masquereference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

func TestConnectUDPLoopbackRoundTripAndPolicy(t *testing.T) {
	// The only permitted egress destination is this process-local UDP echo
	// socket. No public or external destination is contacted by this test.
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen for UDP echo: %v", err)
	}
	defer echoConn.Close()

	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, peer, readErr := echoConn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			if _, writeErr := echoConn.WriteToUDP(buf[:n], peer); writeErr != nil {
				return
			}
		}
	}()

	proxyPacketConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen for HTTP/3 proxy: %v", err)
	}
	defer proxyPacketConn.Close()

	serverTLS, clientRoots := testMASQUETLSConfig(t)
	proxyTemplate := uritemplate.MustNew(fmt.Sprintf(
		"https://localhost:%d/masque?h={target_host}&p={target_port}",
		proxyPacketConn.LocalAddr().(*net.UDPAddr).Port,
	))

	// Use a logical test destination in the CONNECT-UDP request. The proxy
	// applies the exact allowlist first, then maps this permitted test target
	// to the isolated UDP echo socket. This mirrors masque-go's own test
	// arrangement while keeping all outbound traffic local.
	const allowedLogicalTarget = "echo.test:1234"

	mux := http.NewServeMux()
	var udpProxy masque.Proxy
	mux.HandleFunc("/masque", func(w http.ResponseWriter, r *http.Request) {
		// Test-only authorization gate. Production NOVA authorization must
		// derive identity from the authenticated device/session, not this token.
		if r.Header.Get("Authorization") != "Bearer test-only" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		proxyRequest, parseErr := masque.ParseProxyRequest(r, proxyTemplate)
		if parseErr != nil {
			t.Errorf("parse CONNECT-UDP request: %v", parseErr)
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		if proxyRequest.Target != allowedLogicalTarget {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		// Test-only mapping to the local echo target. A production implementation
		// must resolve and validate the tenant-approved destination before dial.
		proxyRequest.Target = echoConn.LocalAddr().String()
		if proxyErr := udpProxy.Proxy(w, proxyRequest); proxyErr != nil {
			t.Errorf("proxy UDP flow: %v", proxyErr)
		}
	})
	defer udpProxy.Close()

	h3Server := &http3.Server{
		TLSConfig:       serverTLS,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		EnableDatagrams: true,
		Handler:         mux,
	}
	defer h3Server.Close()

	go func() {
		_ = h3Server.Serve(proxyPacketConn)
	}()

	transport := masque.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    clientRoots,
			ServerName: "localhost",
			NextProtos: []string{http3.NextProtoH3},
			MinVersion: tls.VersionTLS13,
		},
		// The test server binds IPv4 loopback only. Keep the TLS authority
		// "localhost" for certificate and URI-template validation, but pin
		// the UDP dial to 127.0.0.1 to avoid platform resolver differences.
		DialAddr: func(ctx context.Context, addr string, tlsConf *tls.Config, quicConf *quic.Config) (*quic.Conn, error) {
			_, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			return quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", port), tlsConf, quicConf)
		},
	}

	newRequest := func(target, authorization string) (*masque.Request, context.CancelFunc, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, reqErr := masque.NewRequest(ctx, proxyTemplate, target)
		if reqErr != nil {
			cancel()
			return nil, nil, reqErr
		}
		if authorization != "" {
			req.Header().Set("Authorization", authorization)
		}
		return req, cancel, nil
	}

	// First establish a successful tunnel and verify an actual UDP datagram
	// round-trip. Keeping this as the first request isolates the data path from
	// the later negative authorization cases.
	allowed, cancelAllowed, err := newRequest(allowedLogicalTarget, "Bearer test-only")
	if err != nil {
		t.Fatalf("create allowed CONNECT-UDP request: %v", err)
	}
	tunnel, response, dialErr := transport.Dial(allowed)
	if dialErr != nil {
		cancelAllowed()
		t.Fatalf("dial allowed CONNECT-UDP target: response=%#v error=%v", response, dialErr)
	}
	if response == nil || response.StatusCode != http.StatusOK {
		_ = tunnel.Close()
		cancelAllowed()
		t.Fatalf("expected HTTP 200, got response %#v", response)
	}

	payload := []byte("NOVA CONNECT-UDP loopback integration")
	if _, err := tunnel.WriteTo(payload, nil); err != nil {
		_ = tunnel.Close()
		cancelAllowed()
		t.Fatalf("write UDP datagram through MASQUE: %v", err)
	}
	if err := tunnel.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		_ = tunnel.Close()
		cancelAllowed()
		t.Fatalf("set proxied UDP read deadline: %v", err)
	}

	buf := make([]byte, 1500)
	n, _, err := tunnel.ReadFrom(buf)
	if err != nil {
		_ = tunnel.Close()
		cancelAllowed()
		t.Fatalf("read UDP echo through MASQUE: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		_ = tunnel.Close()
		cancelAllowed()
		t.Fatalf("unexpected UDP echo: got %q, want %q", buf[:n], payload)
	}
	_ = tunnel.Close()
	cancelAllowed()

	// Missing credentials must be rejected before target processing.
	unauthenticated, cancelUnauthenticated, err := newRequest(allowedLogicalTarget, "")
	if err != nil {
		t.Fatalf("create unauthenticated CONNECT-UDP request: %v", err)
	}
	_, response, dialErr = transport.Dial(unauthenticated)
	cancelUnauthenticated()
	if dialErr == nil {
		t.Fatal("expected unauthenticated CONNECT-UDP request to fail")
	}
	if response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401, got response %#v and error %v", response, dialErr)
	}

	// A valid test credential must not permit an unlisted destination.
	denied, cancelDenied, err := newRequest("blocked.test:9", "Bearer test-only")
	if err != nil {
		t.Fatalf("create denied CONNECT-UDP request: %v", err)
	}
	_, response, dialErr = transport.Dial(denied)
	cancelDenied()
	if dialErr == nil {
		t.Fatal("expected disallowed destination to fail")
	}
	if response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403, got response %#v and error %v", response, dialErr)
	}
}

func testMASQUETLSConfig(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test TLS key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test TLS certificate: %v", err)
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test TLS certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)

	return &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{http3.NextProtoH3},
		MinVersion:   tls.VersionTLS13,
	}, roots
}
