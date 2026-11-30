package main

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatalf("usage: %s <listen-addr> <cert-file> <key-file>", os.Args[0])
	}
	listenAddr, certPath, keyPath := os.Args[1], os.Args[2], os.Args[3]

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		log.Fatalf("load interop certificate: %v", err)
	}
	packetConn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		log.Fatalf("listen for QUIC: %v", err)
	}
	defer packetConn.Close()

	port := packetConn.LocalAddr().(*net.UDPAddr).Port
	template := uritemplate.MustNew(fmt.Sprintf("https://localhost:%d/vpn", port))
	proxy := &connectip.Proxy{}
	mux := http.NewServeMux()
	mux.HandleFunc("/vpn", func(w http.ResponseWriter, r *http.Request) {
		req, parseErr := connectip.ParseProxyRequest(r, template)
		if parseErr != nil {
			if perr, ok := parseErr.(*connectip.ProxyRequestParseError); ok {
				w.WriteHeader(perr.HTTPStatus)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		conn, proxyErr := proxy.Proxy(w, req)
		if proxyErr != nil {
			log.Printf("create CONNECT-IP session: %v", proxyErr)
			return
		}
		if err := echoThreePackets(conn); err != nil {
			log.Printf("CONNECT-IP interop session ended: %v", err)
		}
	})

	server := &http3.Server{
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}),
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		EnableDatagrams: true,
		Handler:         mux,
	}
	defer server.Close()
	go func() {
		if err := server.Serve(packetConn); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP/3 server: %v", err)
		}
	}()

	fmt.Printf("LISTENING %s\n", packetConn.LocalAddr().String())
	_ = os.Stdout.Sync()
	select {}
}

func echoThreePackets(conn *connectip.Conn) error {
	defer conn.Close()
	// Assign an address to the peer and advertise the local subnet. In the
	// reverse direction, packets must be sourced from 10.0.0.0/24 and
	// destined to the peer's assigned address; echoing the request tuple
	// unchanged would correctly fail CONNECT-IP's directional route checks.
	if err := conn.AssignAddresses([]netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}); err != nil {
		return fmt.Errorf("assign peer address: %w", err)
	}
	if err := conn.AdvertiseRoute([]connectip.IPRoute{{
		StartIP:    netip.MustParseAddr("10.0.0.0"),
		EndIP:      netip.MustParseAddr("10.0.0.255"),
		IPProtocol: 0,
	}}); err != nil {
		return fmt.Errorf("advertise route: %w", err)
	}
	for i := 0; i < 3; i++ {
		packet := make([]byte, 1500)
		n, err := conn.ReadPacket(packet)
		if err != nil {
			return fmt.Errorf("read packet %d: %w", i+1, err)
		}
		if err := reverseIPv4Endpoints(packet[:n]); err != nil {
			return fmt.Errorf("prepare reply packet %d: %w", i+1, err)
		}
		if _, err := conn.WritePacket(packet[:n]); err != nil {
			return fmt.Errorf("write reply packet %d: %w", i+1, err)
		}
	}
	return nil
}

func reverseIPv4Endpoints(packet []byte) error {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return fmt.Errorf("expected a complete IPv4 header")
	}
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen < 20 || headerLen > len(packet) {
		return fmt.Errorf("invalid IPv4 header length %d", headerLen)
	}

	var originalSource [4]byte
	copy(originalSource[:], packet[12:16])
	copy(packet[12:16], packet[16:20])
	copy(packet[16:20], originalSource[:])

	// Rebuild the checksum after changing source and destination. WritePacket
	// will decrement TTL and recompute it once more before sending the reply.
	packet[10], packet[11] = 0, 0
	binary.BigEndian.PutUint16(packet[10:12], ipv4HeaderChecksum(packet[:headerLen]))
	return nil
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
