// Command benchmark runs a reproducible loopback CONNECT-UDP baseline.
// It is a protocol-path microbenchmark, not a public-network performance claim.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

type Scenario struct {
	Repetition          int     `json:"repetition"`
	PayloadBytes       int     `json:"payload_bytes"`
	Concurrency        int     `json:"concurrency"`
	IterationsPerWorker int     `json:"iterations_per_worker"`
	Datagrams          int     `json:"datagrams"`
	OneWayPayloadBytes int64   `json:"one_way_payload_bytes"`
	ElapsedMs          float64 `json:"elapsed_ms"`
	ThroughputMbps     float64 `json:"throughput_mbps_one_way"`
	DatagramsPerSecond float64 `json:"datagrams_per_second"`
	P50Ms              float64 `json:"rtt_p50_ms"`
	P95Ms              float64 `json:"rtt_p95_ms"`
	P99Ms              float64 `json:"rtt_p99_ms"`
	CPUTimeMs          float64 `json:"process_cpu_time_ms"`
	HeapAllocDelta     int64   `json:"heap_alloc_delta_bytes"`
	HeapSysBytes       uint64  `json:"heap_sys_bytes_after"`
	MaxRSSKB           int64   `json:"process_max_rss_kb"`
}

type ScenarioSummary struct {
	PayloadBytes           int     `json:"payload_bytes"`
	Concurrency            int     `json:"concurrency"`
	Repetitions            int     `json:"repetitions"`
	ThroughputMedianMbps   float64 `json:"throughput_median_mbps"`
	ThroughputMinMbps      float64 `json:"throughput_min_mbps"`
	ThroughputMaxMbps      float64 `json:"throughput_max_mbps"`
	P95RTTMedianMs         float64 `json:"rtt_p95_median_ms"`
	P95RTTMinMs            float64 `json:"rtt_p95_min_ms"`
	P95RTTMaxMs            float64 `json:"rtt_p95_max_ms"`
}

type Report struct {
	SchemaVersion string     `json:"schema_version"`
	Repetitions   int        `json:"repetitions"`
	CPUModel      string     `json:"cpu_model"`
	TimestampUTC  time.Time  `json:"timestamp_utc"`
	GoVersion     string     `json:"go_version"`
	GOOS          string     `json:"goos"`
	GOARCH        string     `json:"goarch"`
	NumCPU        int        `json:"num_cpu"`
	Hostname      string     `json:"hostname"`
	Kernel        string     `json:"kernel"`
	Transport     string     `json:"transport"`
	Endpoint      string     `json:"endpoint"`
	Notes         []string   `json:"notes"`
	Scenarios     []Scenario        `json:"scenarios"`
	Summaries     []ScenarioSummary `json:"summaries"`
}

func main() {
	iterations := flag.Int("iterations", 250, "round trips per worker and repetition")
	repetitions := flag.Int("repetitions", 5, "independent repetitions per payload/concurrency combination")
	payloadSizes := flag.String("payload-sizes", "64,512,1200", "comma-separated UDP payload sizes in bytes (max 1300)")
	concurrency := flag.String("concurrency", "1,4", "comma-separated number of parallel CONNECT-UDP tunnels")
	output := flag.String("output", "", "optional JSON output path")
	flag.Parse()

	if *iterations < 1 || *iterations > 100000 {
		fatalf("-iterations must be in [1, 100000]")
	}
	if *repetitions < 1 || *repetitions > 50 {
		fatalf("-repetitions must be in [1, 50]")
	}
	sizes, err := parseInts(*payloadSizes)
	if err != nil {
		fatalf("invalid -payload-sizes: %v", err)
	}
	workers, err := parseInts(*concurrency)
	if err != nil {
		fatalf("invalid -concurrency: %v", err)
	}
	for _, n := range sizes {
		if n < 1 || n > 1300 {
			fatalf("payload size %d is outside [1, 1300]", n)
		}
	}
	for _, n := range workers {
		if n < 1 || n > 64 {
			fatalf("concurrency %d is outside [1, 64]", n)
		}
	}

	proxyAddr, echoAddr, cleanup, err := startLoopbackProxy()
	if err != nil {
		fatalf("start loopback proxy: %v", err)
	}
	defer cleanup()

	report := Report{
		SchemaVersion: "1.1",
		Repetitions:   *repetitions,
		CPUModel:      readCPUModel(),
		TimestampUTC:  time.Now().UTC(),
		GoVersion:     runtime.Version(),
		GOOS:          runtime.GOOS,
		GOARCH:        runtime.GOARCH,
		NumCPU:        runtime.NumCPU(),
		Transport:     "HTTP/3 CONNECT-UDP over QUIC; quic-go + masque-go v0.6.0",
		Endpoint:      "IPv4 loopback only",
		Kernel:        readKernelVersion(),
		Notes: []string{
			"One-way application payload goodput; excludes UDP/IP and QUIC/HTTP/3 overhead.",
			"RTT is measured from client WriteTo until the echoed ReadFrom completes.",
			"Each worker owns one QUIC connection and one CONNECT-UDP stream; connection setup is excluded from timed scenarios.",
			"Each payload/concurrency combination is run for the configured number of independent repetitions; summary values use medians across repetitions.",
			"Server egress is restricted to an ephemeral 127.0.0.1 UDP echo socket.",
			"Results are a same-host protocol microbenchmark, not an Internet, cellular, or production capacity claim.",
			"Process CPU and maximum RSS are process-wide observations; RSS is not scenario-isolated.",
		},
	}
	report.Hostname, _ = os.Hostname()

	for _, size := range sizes {
		for _, concurrency := range workers {
			group := make([]Scenario, 0, *repetitions)
			for repetition := 1; repetition <= *repetitions; repetition++ {
				result, runErr := runScenario(proxyAddr, echoAddr, size, concurrency, *iterations)
				if runErr != nil {
					fatalf("scenario payload=%d concurrency=%d repetition=%d: %v", size, concurrency, repetition, runErr)
				}
				result.Repetition = repetition
				group = append(group, result)
				report.Scenarios = append(report.Scenarios, result)
				line, _ := json.Marshal(result)
				fmt.Println(string(line))
			}
			report.Summaries = append(report.Summaries, summarize(group))
		}
	}

	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fatalf("encode report: %v", err)
	}
	if *output != "" {
		if err := os.MkdirAll(filepath.Dir(*output), 0o755); err != nil && filepath.Dir(*output) != "." {
			fatalf("create output directory: %v", err)
		}
		if err := os.WriteFile(*output, append(encoded, '\n'), 0o644); err != nil {
			fatalf("write report: %v", err)
		}
	}
	fmt.Println(string(encoded))
}

func parseInts(raw string) ([]int, error) {
	parts := strings.Split(raw, ",")
	values := make([]int, 0, len(parts))
	for _, part := range parts {
		value, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, nil
}

func startLoopbackProxy() (string, *net.UDPAddr, func(), error) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return "", nil, nil, err
	}
	go echoLoop(echoConn)

	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		echoConn.Close()
		return "", nil, nil, err
	}
	cert, roots, err := benchmarkTLSConfig()
	if err != nil {
		packetConn.Close()
		echoConn.Close()
		return "", nil, nil, err
	}

	proxyAddr := packetConn.LocalAddr().String()
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)
	template := uritemplate.MustNew(fmt.Sprintf(
		"https://localhost:%d/masque?h={target_host}&p={target_port}",
		packetConn.LocalAddr().(*net.UDPAddr).Port,
	))
	proxy := &masque.Proxy{}
	mux := http.NewServeMux()
	mux.HandleFunc("/masque", func(w http.ResponseWriter, r *http.Request) {
		req, parseErr := masque.ParseProxyRequest(r, template)
		if parseErr != nil {
			if perr, ok := parseErr.(*masque.ProxyRequestParseError); ok {
				w.WriteHeader(perr.HTTPStatus)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		// Benchmark server intentionally permits only its own ephemeral
		// loopback echo socket. It cannot act as an open proxy.
		if req.Target != echoAddr.String() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		targetConn, dialErr := net.DialUDP("udp4", nil, echoAddr)
		if dialErr != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if proxyErr := proxy.ProxyConnectedSocket(w, req, targetConn); proxyErr != nil {
			// The client may close the stream at the end of a scenario.
		}
	})
	server := &http3.Server{
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}),
		QUICConfig:      &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
		EnableDatagrams: true,
		Handler:         mux,
	}
	go func() { _ = server.Serve(packetConn) }()

	transportRoots = roots
	cleanup := func() {
		_ = server.Close()
		_ = proxy.Close()
		_ = packetConn.Close()
		_ = echoConn.Close()
	}
	return proxyAddr, echoAddr, cleanup, nil
}

var transportRoots *x509.CertPool

func runScenario(proxyAddr string, echoAddr *net.UDPAddr, payloadSize, concurrency, iterations int) (Scenario, error) {
	return runScenarioWithTemplate(proxyAddr, echoAddr, payloadSize, concurrency, iterations)
}

func runScenarioWithTemplate(proxyAddr string, echoAddr *net.UDPAddr, payloadSize, concurrency, iterations int) (Scenario, error) {
	roots := transportRoots
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte((i*31 + payloadSize) & 0xff)
	}

	conns := make([]*masque.Conn, concurrency)
	for i := 0; i < concurrency; i++ {
		template := uritemplate.MustNew(fmt.Sprintf(
			"https://localhost:%s/masque?h={target_host}&p={target_port}",
			portFromHostPort(proxyAddr),
		))
		req, err := masque.NewRequest(context.Background(), template, echoAddr.String())
		if err != nil {
			closeConns(conns)
			return Scenario{}, err
		}
		transport := masque.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				NextProtos: []string{http3.NextProtoH3},
				MinVersion: tls.VersionTLS13,
			},
			QUICConfig: &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
			DialAddr: func(ctx context.Context, addr string, tlsConf *tls.Config, quicConf *quic.Config) (*quic.Conn, error) {
				_, port, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					return nil, splitErr
				}
				return quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", port), tlsConf, quicConf)
			},
		}
		conn, response, err := transport.Dial(req)
		if err != nil {
			closeConns(conns)
			return Scenario{}, fmt.Errorf("dial worker %d: response=%#v: %w", i, response, err)
		}
		if response == nil || response.StatusCode != http.StatusOK {
			_ = conn.Close()
			closeConns(conns)
			return Scenario{}, fmt.Errorf("worker %d expected HTTP 200, got %#v", i, response)
		}
		conns[i] = conn
	}

	// Warm one packet on every tunnel before collecting measurements.
	for i, conn := range conns {
		if _, err := conn.WriteTo(payload, echoAddr); err != nil {
			closeConns(conns)
			return Scenario{}, fmt.Errorf("warm-up write worker %d: %w", i, err)
		}
		buf := make([]byte, payloadSize)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			closeConns(conns)
			return Scenario{}, fmt.Errorf("warm-up read worker %d: %w", i, err)
		}
		if !bytes.Equal(buf[:n], payload) {
			closeConns(conns)
			return Scenario{}, fmt.Errorf("warm-up payload mismatch worker %d", i)
		}
	}

	total := concurrency * iterations
	latencies := make(chan int64, total)
	errorsCh := make(chan error, concurrency)

	var beforeCPU, afterCPU syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &beforeCPU)
	var beforeMem, afterMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)

	start := time.Now()
	var wg sync.WaitGroup
	for worker, conn := range conns {
		wg.Add(1)
		go func(worker int, conn *masque.Conn) {
			defer wg.Done()
			buf := make([]byte, payloadSize)
			for sequence := 0; sequence < iterations; sequence++ {
				t0 := time.Now()
				if _, err := conn.WriteTo(payload, echoAddr); err != nil {
					errorsCh <- fmt.Errorf("worker %d write %d: %w", worker, sequence, err)
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				n, _, err := conn.ReadFrom(buf)
				if err != nil {
					errorsCh <- fmt.Errorf("worker %d read %d: %w", worker, sequence, err)
					return
				}
				if n != len(payload) || !bytes.Equal(buf[:n], payload) {
					errorsCh <- fmt.Errorf("worker %d payload mismatch at sequence %d", worker, sequence)
					return
				}
				latencies <- time.Since(t0).Nanoseconds()
			}
		}(worker, conn)
	}
	wg.Wait()
	elapsed := time.Since(start)
	close(latencies)
	close(errorsCh)
	closeConns(conns)

	for err := range errorsCh {
		if err != nil {
			return Scenario{}, err
		}
	}

	values := make([]int64, 0, total)
	for ns := range latencies {
		values = append(values, ns)
	}
	if len(values) != total {
		return Scenario{}, fmt.Errorf("collected %d latency samples, expected %d", len(values), total)
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })

	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &afterCPU)
	runtime.ReadMemStats(&afterMem)
	cpuMs := timevalMs(afterCPU.Utime) + timevalMs(afterCPU.Stime) - timevalMs(beforeCPU.Utime) - timevalMs(beforeCPU.Stime)

	totalBytes := int64(payloadSize) * int64(total)
	elapsedSeconds := elapsed.Seconds()
	return Scenario{
		PayloadBytes:        payloadSize,
		Concurrency:         concurrency,
		IterationsPerWorker: iterations,
		Datagrams:           total,
		OneWayPayloadBytes:  totalBytes,
		ElapsedMs:           float64(elapsed.Microseconds()) / 1000,
		ThroughputMbps:      float64(totalBytes*8) / elapsedSeconds / 1_000_000,
		DatagramsPerSecond:  float64(total) / elapsedSeconds,
		P50Ms:               percentileMs(values, 0.50),
		P95Ms:               percentileMs(values, 0.95),
		P99Ms:               percentileMs(values, 0.99),
		CPUTimeMs:           math.Max(0, cpuMs),
		HeapAllocDelta:      int64(afterMem.HeapAlloc) - int64(beforeMem.HeapAlloc),
		HeapSysBytes:        afterMem.HeapSys,
		MaxRSSKB:            afterCPU.Maxrss,
	}, nil
}

func closeConns(conns []*masque.Conn) {
	for _, conn := range conns {
		if conn != nil {
			_ = conn.Close()
		}
	}
}

func percentileMs(values []int64, percentile float64) float64 {
	if len(values) == 0 {
		return 0
	}
	index := int(math.Ceil(percentile*float64(len(values)))) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(values) {
		index = len(values) - 1
	}
	return float64(values[index]) / 1_000_000
}

func timevalMs(value syscall.Timeval) float64 {
	return float64(value.Sec)*1000 + float64(value.Usec)/1000
}

func portFromHostPort(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		panic(err)
	}
	return port
}

func readCPUModel() string {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "model name", "Hardware", "Processor":
			if value = strings.TrimSpace(value); value != "" {
				return value
			}
		}
	}
	return "unknown"
}

func medianFloat64(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 0 {
		return (sorted[mid-1] + sorted[mid]) / 2
	}
	return sorted[mid]
}

func summarize(scenarios []Scenario) ScenarioSummary {
	if len(scenarios) == 0 {
		return ScenarioSummary{}
	}
	throughputs := make([]float64, 0, len(scenarios))
	p95s := make([]float64, 0, len(scenarios))
	minThroughput, maxThroughput := math.Inf(1), math.Inf(-1)
	minP95, maxP95 := math.Inf(1), math.Inf(-1)
	for _, scenario := range scenarios {
		throughputs = append(throughputs, scenario.ThroughputMbps)
		p95s = append(p95s, scenario.P95Ms)
		minThroughput = math.Min(minThroughput, scenario.ThroughputMbps)
		maxThroughput = math.Max(maxThroughput, scenario.ThroughputMbps)
		minP95 = math.Min(minP95, scenario.P95Ms)
		maxP95 = math.Max(maxP95, scenario.P95Ms)
	}
	return ScenarioSummary{
		PayloadBytes:         scenarios[0].PayloadBytes,
		Concurrency:          scenarios[0].Concurrency,
		Repetitions:          len(scenarios),
		ThroughputMedianMbps: medianFloat64(throughputs),
		ThroughputMinMbps:    minThroughput,
		ThroughputMaxMbps:    maxThroughput,
		P95RTTMedianMs:       medianFloat64(p95s),
		P95RTTMinMs:          minP95,
		P95RTTMaxMs:          maxP95,
	}
}

func readCPUModel() string {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(data), "\\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "model name", "Hardware", "Processor":
			if value = strings.TrimSpace(value); value != "" {
				return value
			}
		}
	}
	return "unknown"
}

func readKernelVersion() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func benchmarkTLSConfig() (tls.Certificate, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(17),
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
		return tls.Certificate{}, nil, err
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return certificate, roots, nil
}

func echoLoop(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if _, err := conn.WriteToUDP(buf[:n], peer); err != nil {
			return
		}
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
