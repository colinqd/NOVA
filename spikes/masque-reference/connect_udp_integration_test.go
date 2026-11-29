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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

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
		"https://127.0.0.1:%d/masque?h={target_host}&p={target_port}",
		proxyPacketConn.LocalAddr().(*net.UDPAddr).Port,
	))
	allowedTarget := echoConn.LocalAddr().String()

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
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		// Enforce exact destination allowlisting before masque-go can resolve
		// or open any outbound UDP socket.
		if proxyRequest.Target != allowedTarget {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		if proxyErr := udpProxy.Proxy(w, proxyRequest); proxyErr != nil {
			t.Errorf("proxy UDP flow: %v", proxyErr)
		}
	})
	defer udpProxy.Close()

	h3Server := &http3.Server{
		TLSConfig:      serverTLS,
		QUICConfig:     &quic.Config{EnableDatagrams: true},
		EnableDatagrams: true,
		Handler:        mux,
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
	}

	// Missing credentials must be rejected before target processing.
	unauthenticated, err := masque.NewRequest(ctx, proxyTemplate, allowedTarget)
	if err != nil {
		t.Fatalf("create unauthenticated CONNECT-UDP request: %v", err)
	}
	_, response, err := transport.Dial(unauthenticated)
	if err == nil {
		t.Fatal("expected unauthenticated CONNECT-UDP request to fail")
	}
	if response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401, got response %#v and error %v", response, err)
	}

	// A valid test credential must not permit an unlisted loopback target.
	denied, err := masque.NewRequest(ctx, proxyTemplate, "127.0.0.2:9")
	if err != nil {
		t.Fatalf("create denied CONNECT-UDP request: %v", err)
	}
	denied.Header().Set("Authorization", "Bearer test-only")
	_, response, err = transport.Dial(denied)
	if err == nil {
		t.Fatal("expected disallowed destination to fail")
	}
	if response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403, got response %#v and error %v", response, err)
	}

	// The explicitly allowed local echo target must carry a real UDP datagram
	// through HTTP/3 CONNECT-UDP and return the identical payload.
	allowed, err := masque.NewRequest(ctx, proxyTemplate, allowedTarget)
	if err != nil {
		t.Fatalf("create allowed CONNECT-UDP request: %v", err)
	}
	allowed.Header().Set("Authorization", "Bearer test-only")

	tunnel, response, err := transport.Dial(allowed)
	if err != nil {
		t.Fatalf("dial allowed CONNECT-UDP target: response=%#v error=%v", response, err)
	}
	if response == nil || response.StatusCode != http.StatusOK {
		_ = tunnel.Close()
		t.Fatalf("expected HTTP 200, got response %#v", response)
	}
	defer tunnel.Close()

	payload := []byte("NOVA CONNECT-UDP loopback integration")
	if _, err := tunnel.WriteTo(payload, echoConn.LocalAddr()); err != nil {
		t.Fatalf("write UDP datagram through MASQUE: %v", err)
	}
	if err := tunnel.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set proxied UDP read deadline: %v", err)
	}

	buf := make([]byte, 1500)
	n, _, err := tunnel.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read UDP echo through MASQUE: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("unexpected UDP echo: got %q, want %q", buf[:n], payload)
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
