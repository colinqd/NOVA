//go:build linux && nova_tun_integration

package connectipreference_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/sys/unix"
)

const (
	tunSetIFF = 0x400454ca
	iffTUN    = 0x0001
	iffNoPI   = 0x1000
)

func TestConnectIPLinuxTUNUDPForwarding(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux TUN integration test")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN; CI invokes this test with sudo")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("TUN device unavailable: %v", err)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 is required for the TUN integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	clientNS := fmt.Sprintf("nova-c-%d", os.Getpid()%10000)
	serverNS := fmt.Sprintf("nova-s-%d", os.Getpid()%10000)
	createNetNS(t, clientNS)
	createNetNS(t, serverNS)

	clientIP := net.ParseIP("198.18.10.1").To4()
	serverIP := net.ParseIP("198.18.10.2").To4()
	clientTun := createTUN(t, clientNS, "novac0", "198.18.10.1/32", "198.18.10.2/32")
	serverTun := createTUN(t, serverNS, "novas0", "198.18.10.2/32", "198.18.10.1/32")

	var serverUDP *net.UDPConn
	if err := withNetNS(serverNS, func() error {
		var listenErr error
		serverUDP, listenErr = net.ListenUDP("udp4", &net.UDPAddr{IP: serverIP, Port: 39091})
		return listenErr
	}); err != nil {
		t.Fatalf("listen in server network namespace: %v", err)
	}
	defer serverUDP.Close()

	var clientUDP *net.UDPConn
	if err := withNetNS(clientNS, func() error {
		var listenErr error
		clientUDP, listenErr = net.ListenUDP("udp4", &net.UDPAddr{IP: clientIP, Port: 0})
		return listenErr
	}); err != nil {
		t.Fatalf("listen in client network namespace: %v", err)
	}
	defer clientUDP.Close()

	echoDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, peer, err := serverUDP.ReadFromUDP(buf)
		if err != nil {
			echoDone <- fmt.Errorf("read UDP request: %w", err)
			return
		}
		_, err = serverUDP.WriteToUDP(buf[:n], peer)
		if err != nil {
			echoDone <- fmt.Errorf("write UDP reply: %w", err)
			return
		}
		echoDone <- nil
	}()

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

	serverConns := make(chan *connectip.Conn, 1)
	proxy := &connectip.Proxy{}
	mux := http.NewServeMux()
	mux.HandleFunc("/connect-ip", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-only" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		proxyReq, parseErr := connectip.ParseProxyRequest(r, template)
		if parseErr != nil {
			t.Errorf("parse CONNECT-IP request: %v", parseErr)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		serverConn, proxyErr := proxy.Proxy(w, proxyReq)
		if proxyErr != nil {
			t.Errorf("create CONNECT-IP proxy connection: %v", proxyErr)
			return
		}
		serverConns <- serverConn
	})

	h3Server := &http3.Server{
		TLSConfig:       serverTLS,
		QUICConfig:      &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
		EnableDatagrams: true,
		Handler:         mux,
	}
	defer h3Server.Close()
	go func() { _ = h3Server.Serve(proxyPacketConn) }()

	request, err := connectip.NewRequest(ctx, template)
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
		if clientConn != nil {
			_ = clientConn.Close()
		}
		t.Fatalf("expected HTTP 200, got %#v", response)
	}
	defer clientConn.Close()

	var serverConn *connectip.Conn
	select {
	case serverConn = <-serverConns:
	case <-ctx.Done():
		t.Fatalf("server CONNECT-IP connection not established: %v", ctx.Err())
	}
	defer serverConn.Close()

	clientPrefix := netip.PrefixFrom(netip.MustParseAddr("198.18.10.1"), 32)
	serverPrefix := netip.PrefixFrom(netip.MustParseAddr("198.18.10.2"), 32)
	// Each endpoint assigns its own tunnel address to the peer. This gives
	// CONNECT-IP enough address state to validate traffic in both directions.
	if err := serverConn.AssignAddresses([]netip.Prefix{clientPrefix}); err != nil {
		t.Fatalf("assign client tunnel address: %v", err)
	}
	if err := clientConn.AssignAddresses([]netip.Prefix{serverPrefix}); err != nil {
		t.Fatalf("assign server tunnel address: %v", err)
	}
	if _, err := clientConn.ReceiveAddressAssignment(ctx); err != nil {
		t.Fatalf("receive client address assignment: %v", err)
	}
	if _, err := serverConn.ReceiveAddressAssignment(ctx); err != nil {
		t.Fatalf("receive server address assignment: %v", err)
	}

	pumpErrors := make(chan error, 4)
	startTunToConnectIP(clientTun, clientConn, pumpErrors)
	startConnectIPToTun(clientConn, clientTun, pumpErrors)
	startTunToConnectIP(serverTun, serverConn, pumpErrors)
	startConnectIPToTun(serverConn, serverTun, pumpErrors)

	payload := []byte("NOVA Linux TUN to CONNECT-IP bidirectional UDP")
	if _, err := clientUDP.WriteToUDP(payload, &net.UDPAddr{IP: serverIP, Port: 39091}); err != nil {
		t.Fatalf("send UDP payload into client TUN route: %v", err)
	}
	if err := clientUDP.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("set client UDP read deadline: %v", err)
	}
	buf := make([]byte, 2048)
	n, _, readErr := clientUDP.ReadFromUDP(buf)
	if readErr != nil {
		select {
		case pumpErr := <-pumpErrors:
			t.Fatalf("TUN/tunnel packet pump failed: %v (UDP receive error: %v)", pumpErr, readErr)
		case echoErr := <-echoDone:
			if echoErr != nil {
				t.Fatalf("server UDP endpoint failed: %v (UDP receive error: %v)", echoErr, readErr)
			}
			t.Fatalf("UDP response did not return through CONNECT-IP: %v", readErr)
		default:
			t.Fatalf("UDP response did not return through CONNECT-IP: %v", readErr)
		}
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("unexpected UDP echo: got %q, want %q", buf[:n], payload)
	}
	select {
	case err := <-echoDone:
		if err != nil {
			t.Fatalf("server UDP echo failed: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("server UDP echo did not finish: %v", ctx.Err())
	}
}

func createNetNS(t *testing.T, name string) {
	t.Helper()
	if err := runIP("netns", "add", name); err != nil {
		t.Fatalf("create network namespace %s: %v", name, err)
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "del", name).Run()
	})
}

type tunDevice struct {
	fd int
}

func (tun *tunDevice) Read(packet []byte) (int, error) {
	for {
		n, err := syscall.Read(tun.fd, packet)
		if err == syscall.EINTR {
			continue
		}
		return n, err
	}
}

func (tun *tunDevice) Write(packet []byte) (int, error) {
	for {
		n, err := syscall.Write(tun.fd, packet)
		if err == syscall.EINTR {
			continue
		}
		return n, err
	}
}

func (tun *tunDevice) Close() error {
	return syscall.Close(tun.fd)
}

func createTUN(t *testing.T, namespace, requestedName, address, peerRoute string) *tunDevice {
	t.Helper()
	var tun *tunDevice
	err := withNetNS(namespace, func() error {
		fd, openErr := syscall.Open("/dev/net/tun", syscall.O_RDWR, 0)
		if openErr != nil {
			return openErr
		}

		var ifr [40]byte // Linux amd64 struct ifreq
		copy(ifr[:16], requestedName)
		binary.LittleEndian.PutUint16(ifr[16:18], uint16(iffTUN|iffNoPI))
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIFF, uintptr(unsafe.Pointer(&ifr[0])))
		if errno != 0 {
			_ = syscall.Close(fd)
			return errno
		}
		actualName := strings.TrimRight(string(ifr[:16]), "\x00")
		if err := runIP("addr", "add", address, "dev", actualName); err != nil {
			_ = syscall.Close(fd)
			return err
		}
		if err := runIP("link", "set", "dev", actualName, "mtu", "1500", "up"); err != nil {
			_ = syscall.Close(fd)
			return err
		}
		if err := runIP("route", "add", peerRoute, "dev", actualName); err != nil {
			_ = syscall.Close(fd)
			return err
		}
		tun = &tunDevice{fd: fd}
		return nil
	})
	if err != nil {
		t.Fatalf("create TUN %s in namespace %s: %v", requestedName, namespace, err)
	}
	t.Cleanup(func() { _ = tun.Close() })
	return tun
}

func runIP(args ...string) error {
	cmd := exec.Command("ip", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func withNetNS(namespace string, fn func() error) (err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	original, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return err
	}
	defer original.Close()
	target, err := os.Open("/var/run/netns/" + namespace)
	if err != nil {
		return err
	}
	defer target.Close()

	if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("enter network namespace %s: %w", namespace, err)
	}
	defer func() {
		if restoreErr := unix.Setns(int(original.Fd()), unix.CLONE_NEWNET); restoreErr != nil && err == nil {
			err = fmt.Errorf("restore original network namespace: %w", restoreErr)
		}
	}()
	return fn()
}

func startTunToConnectIP(tun *tunDevice, conn *connectip.Conn, errors chan<- error) {
	go func() {
		packet := make([]byte, 65535)
		for {
			n, err := tun.Read(packet)
			if err != nil {
				errors <- fmt.Errorf("read TUN packet: %w", err)
				return
			}
			icmp, err := conn.WritePacket(packet[:n])
			if err != nil {
				errors <- fmt.Errorf("write IP packet to CONNECT-IP: %w", err)
				return
			}
			if len(icmp) > 0 {
				if _, err := tun.Write(icmp); err != nil {
					errors <- fmt.Errorf("write ICMP response to TUN: %w", err)
					return
				}
			}
		}
	}()
}

func startConnectIPToTun(conn *connectip.Conn, tun *tunDevice, errors chan<- error) {
	go func() {
		packet := make([]byte, 65535)
		for {
			n, err := conn.ReadPacket(packet)
			if err != nil {
				errors <- fmt.Errorf("read packet from CONNECT-IP: %w", err)
				return
			}
			if _, err := tun.Write(packet[:n]); err != nil {
				errors <- fmt.Errorf("inject CONNECT-IP packet into TUN: %w", err)
				return
			}
		}
	}()
}
