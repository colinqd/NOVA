package main

import (
	"crypto/tls"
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
	if err := conn.AssignAddresses([]netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}); err != nil {
		return fmt.Errorf("assign peer address: %w", err)
	}
	if err := conn.AdvertiseRoute([]connectip.IPRoute{{
		StartIP: netip.MustParseAddr("10.0.0.0"),
		EndIP: netip.MustParseAddr("10.0.0.255"),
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
		if _, err := conn.WritePacket(packet[:n]); err != nil {
			return fmt.Errorf("echo packet %d: %w", i+1, err)
		}
	}
	return nil
}
