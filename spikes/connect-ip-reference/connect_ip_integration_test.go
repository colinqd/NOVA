package connectipreference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

func TestConnectIPLoopbackPacketRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	proxyPacketConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen for HTTP/3 proxy: %v", err)
	}
	defer proxyPacketConn.Close()

	serverTLS, clientRoots := testConnectIPTLSConfig(t)
	template := uritemplate.MustNew(fmt.Sprintf(
		"https://localhost:%d/connect-ip",
		proxyPacketConn.LocalAddr().(*net.UDPAddr).Port,
	))

	serverConnections := make(chan *connectip.Conn, 1)
	proxy := &connectip.Proxy{}
	mux := http.NewServeMux()
	mux.HandleFunc("/connect-ip", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-only" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		proxyRequest, parseErr := connectip.ParseProxyRequest(r, template)
		if parseErr != nil {
			t.Errorf("parse CONNECT-IP request: %v", parseErr)
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		serverConn, proxyErr := proxy.Proxy(w, proxyRequest)
		if proxyErr != nil {
			t.Errorf("create CONNECT-IP proxy connection: %v", proxyErr)
			return
		}
		serverConnections <- serverConn
	})

	h3Server := &http3.Server{
		TLSConfig:       serverTLS,
		QUICConfig:      &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
		EnableDatagrams: true,
		Handler:         mux,
	}
	defer h3Server.Close()
	go func() {
		_ = h3Server.Serve(proxyPacketConn)
	}()

	requestCtx, cancelRequest := context.WithTimeout(ctx, 8*time.Second)
	defer cancelRequest()
	request, err := connectip.NewRequest(requestCtx, template)
	if err != nil {
		t.Fatalf("create CONNECT-IP request: %v", err)
	}
	request.Header().Set("Authorization", "Bearer test-only")

	transport := &connectip.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    clientRoots,
			ServerName: "localhost",
			NextProtos: []string{http3.NextProtoH3},
			MinVersion: tls.VersionTLS13,
		},
		QUICConfig: &quic.Config{
			EnableDatagrams:   true,
			InitialPacketSize: 1350,
		},
		DialAddr: func(ctx context.Context, addr string, tlsConf *tls.Config, quicConf *quic.Config) (*quic.Conn, error) {
			_, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			return quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", port), tlsConf, quicConf)
		},
	}

	clientConn, response, err := transport.Dial(request)
	if err != nil {
		t.Fatalf("dial CONNECT-IP proxy: response=%#v error=%v", response, err)
	}
	if response == nil || response.StatusCode != http.StatusOK {
		_ = clientConn.Close()
		t.Fatalf("expected HTTP 200 from CONNECT-IP proxy, got %#v", response)
	}
	defer clientConn.Close()

	var serverConn *connectip.Conn
	select {
	case serverConn = <-serverConnections:
	case <-ctx.Done():
		t.Fatalf("proxy did not establish server-side CONNECT-IP connection: %v", ctx.Err())
	}
	defer serverConn.Close()

	// Exchange the RFC 9484 address-assignment and route-advertisement capsules.
	assignedPrefix := netip.MustParsePrefix("192.0.2.10/32")
	route := connectip.IPRoute{
		StartIP:    netip.MustParseAddr("198.51.100.0"),
		EndIP:      netip.MustParseAddr("198.51.100.255"),
		IPProtocol: 0, // all IP protocols
	}
	if err := serverConn.AssignAddresses([]netip.Prefix{assignedPrefix}); err != nil {
		t.Fatalf("assign client address: %v", err)
	}
	if err := serverConn.AdvertiseRoute([]connectip.IPRoute{route}); err != nil {
		t.Fatalf("advertise client route: %v", err)
	}

	assigned, err := clientConn.ReceiveAddressAssignment(ctx)
	if err != nil {
		t.Fatalf("receive CONNECT-IP address assignment: %v", err)
	}
	if len(assigned) != 1 || assigned[0].IPPrefix != assignedPrefix {
		t.Fatalf("unexpected address assignment: got %#v, want %s", assigned, assignedPrefix)
	}
	routes, err := clientConn.Routes(ctx)
	if err != nil {
		t.Fatalf("receive CONNECT-IP route advertisement: %v", err)
	}
	if len(routes) != 1 || routes[0] != route {
		t.Fatalf("unexpected route advertisement: got %#v, want %#v", routes, route)
	}

	// This is a synthetic, valid IPv4 packet. It never leaves the local process.
	// The CONNECT-IP API decrements TTL and recalculates the IPv4 header checksum
	// before placing the IP packet into a QUIC DATAGRAM.
	packet := makeTestIPv4Packet(
		netip.MustParseAddr("192.0.2.10"),
		netip.MustParseAddr("198.51.100.42"),
	)
	if icmp, writeErr := clientConn.WritePacket(packet); writeErr != nil {
		t.Fatalf("write IP packet through CONNECT-IP: %v", writeErr)
	} else if len(icmp) != 0 {
		t.Fatalf("unexpected ICMP response for a permitted packet: %x", icmp)
	}

	type packetResult struct {
		packet []byte
		err    error
	}
	received := make(chan packetResult, 1)
	go func() {
		buf := make([]byte, 1500)
		n, readErr := serverConn.ReadPacket(buf)
		if readErr != nil {
			received <- packetResult{err: readErr}
			return
		}
		received <- packetResult{packet: append([]byte(nil), buf[:n]...)}
	}()

	select {
	case result := <-received:
		if result.err != nil {
			t.Fatalf("read IP packet from CONNECT-IP tunnel: %v", result.err)
		}
		if len(result.packet) != 20 {
			t.Fatalf("unexpected proxied IPv4 packet length: got %d, want 20", len(result.packet))
		}
		if result.packet[8] != 63 {
			t.Fatalf("IPv4 TTL was not decremented: got %d, want 63", result.packet[8])
		}
		if ipv4HeaderChecksum(result.packet[:20]) != 0 {
			t.Fatal("IPv4 header checksum is invalid after CONNECT-IP forwarding")
		}
		if !net.IP(result.packet[12:16]).Equal(net.IPv4(192, 0, 2, 10)) ||
			!net.IP(result.packet[16:20]).Equal(net.IPv4(198, 51, 100, 42)) {
			t.Fatalf("unexpected proxied packet addresses: %v -> %v", result.packet[12:16], result.packet[16:20])
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for IP packet over CONNECT-IP: %v", ctx.Err())
	}
}

func makeTestIPv4Packet(src, dst netip.Addr) []byte {
	packet := make([]byte, 20)
	packet[0] = 0x45 // IPv4, 20-byte header
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64 // TTL
	packet[9] = 253 // experimental upper-layer protocol
	copy(packet[12:16], src.AsSlice())
	copy(packet[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(packet[10:12], ipv4HeaderChecksum(packet))
	return packet
}

func ipv4HeaderChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	if len(header)%2 == 1 {
		sum += uint32(header[len(header)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func testConnectIPTLSConfig(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test TLS key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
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
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test TLS certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)

	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{http3.NextProtoH3},
		MinVersion:   tls.VersionTLS13,
	}, roots
}
