package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatalf("usage: %s <listen-addr> <cert-file> <key-file>", os.Args[0])
	}
	listenAddr, certPath, keyPath := os.Args[1], os.Args[2], os.Args[3]

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		log.Fatalf("load test TLS certificate: %v", err)
	}

	// Test-only UDP echo endpoint. The logical target echo.test:<port> is
	// allowlisted below and mapped to this loopback socket after validation.
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		log.Fatalf("listen for local UDP echo: %v", err)
	}
	defer echoConn.Close()
	go runEcho(echoConn)

	packetConn, err := net.ListenPacket("udp4", listenAddr)
	if err != nil {
		log.Fatalf("listen for QUIC: %v", err)
	}
	defer packetConn.Close()

	proxyAddr := packetConn.LocalAddr().String()
	echoPort := echoConn.LocalAddr().(*net.UDPAddr).Port
	allowedTarget := fmt.Sprintf("echo.test:%d", echoPort)

	template := uritemplate.MustNew(fmt.Sprintf(
		"https://%s/.well-known/masque/udp/{target_host}/{target_port}/",
		proxyAddr,
	))
	proxy := &masque.Proxy{}
	defer proxy.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Preserve the independent peer's negative test expectations.
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		req, parseErr := masque.ParseProxyRequest(r, template)
		if parseErr != nil {
			if perr, ok := parseErr.(*masque.ProxyRequestParseError); ok {
				w.WriteHeader(perr.HTTPStatus)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}

		// Exact test-only allowlist. Never resolve an arbitrary host from the
		// peer. The logical test target maps to this process-local echo socket.
		// Loopback destinations remain denied, including the peer's 127.0.0.1:53 case.
		if req.Target == "127.0.0.1:53" || req.Target != allowedTarget {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		targetConn, dialErr := net.DialUDP("udp4", nil, echoConn.LocalAddr().(*net.UDPAddr))
		if dialErr != nil {
			log.Printf("dial test echo socket: %v", dialErr)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if proxyErr := proxy.ProxyConnectedSocket(w, req, targetConn); proxyErr != nil {
			log.Printf("CONNECT-UDP proxy session: %v", proxyErr)
		}
	})

	server := &http3.Server{
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}),
		QUICConfig:      &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
		EnableDatagrams: true,
		Handler:         mux,
	}
	defer server.Close()

	go func() {
		if serveErr := server.Serve(packetConn); serveErr != nil && serveErr != http.ErrServerClosed {
			log.Printf("HTTP/3 server: %v", serveErr)
		}
	}()

	fmt.Printf("LISTENING %s\n", proxyAddr)
	fmt.Printf("ECHO_TARGET %s\n", allowedTarget)
	_ = os.Stdout.Sync()
	select {}
}

func runEcho(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if _, err := conn.WriteToUDP(buf[:n], peer); err != nil {
			log.Printf("UDP echo reply: %v", err)
		}
	}
}
