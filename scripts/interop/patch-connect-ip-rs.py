#!/usr/bin/env python3
"""Adapt a pinned connect-ip-rs interop test to NOVA's current Go proxy.

The protocol implementation remains the upstream Rust Quinn + h3 client.
Only its test launcher and synthetic IPv4 fixture are adapted.
"""

from pathlib import Path
import os

repo = Path(os.environ["CONNECT_IP_RS_DIR"])
test_file = repo / "tests" / "go_proxy.rs"
source = test_file.read_text(encoding="utf-8")

start_marker = "fn start_go_proxy(cert_dir: &std::path::Path) -> (Child, SocketAddr) {"
end_marker = "\n#[tokio::test]"
start = source.find(start_marker)
end = source.find(end_marker, start)
if start < 0 or end < 0:
    raise SystemExit("Pinned connect-ip-rs test helper layout changed; review before adapting.")

replacement = r'''fn start_go_proxy(cert_dir: &std::path::Path) -> (Child, SocketAddr) {
    let go_dir = PathBuf::from(
        std::env::var("NOVA_INTEROP_GO_DIR")
            .expect("NOVA_INTEROP_GO_DIR must point to NOVA's connect-ip-reference module"),
    );

    let mut child = Command::new("go")
        .args(["run", "./cmd/interop-proxy", "127.0.0.1:0"])
        .arg(cert_dir.join("cert.pem"))
        .arg(cert_dir.join("key.pem"))
        .current_dir(&go_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to start NOVA's connect-ip-go v0.8.0 interop proxy");

    let stdout = child.stdout.take().unwrap();
    let reader = BufReader::new(stdout);

    let mut addr = None;
    for line in reader.lines() {
        let line = line.unwrap();
        eprintln!("[nova-go-proxy] {}", line);
        if let Some(rest) = line.strip_prefix("LISTENING ") {
            addr = Some(rest.parse::<SocketAddr>().unwrap());
            break;
        }
    }

    let addr = addr.expect("NOVA Go proxy did not print LISTENING line");
    (child, addr)
}
'''
source = source[:start] + replacement + source[end:]

# A valid IPv4 datagram must include a correct header checksum. The previous
# upstream fixture left bytes 10..12 at zero, which connect-ip-go correctly
# rejects during packet validation.
needle = "    ipv4_packet[19] = 1;"
replacement_packet = """    ipv4_packet[19] = 1;
    let checksum = ipv4_header_checksum(&ipv4_packet[..20]);
    ipv4_packet[10..12].copy_from_slice(&checksum.to_be_bytes());"""
if source.count(needle) != 1:
    raise SystemExit("Pinned connect-ip-rs IPv4 fixture changed; review checksum patch.")
source = source.replace(needle, replacement_packet)

checksum_helper = r'''
fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

'''
marker = "#[tokio::test]"
if source.count(marker) != 1:
    raise SystemExit("Pinned connect-ip-rs test marker changed; review checksum helper insertion.")
source = source.replace(marker, checksum_helper + marker, 1)
source = source.replace("use connect_ip_rs::session::Capsule;\n", "")
echo_anchor = """        assert_eq!(echoed_packet.len(), 20);
        eprintln!("[rust] Received echo #{} ({} bytes)", i + 1, echoed_packet.len());"""
echo_assertions = """        assert_eq!(echoed_packet.len(), 20);
        assert_eq!(&echoed_packet[12..16], &[10, 0, 0, 1], "reply source must be the advertised server route");
        assert_eq!(&echoed_packet[16..20], &[100, 64, 0, 1], "reply destination must be the assigned client address");
        assert_eq!(echoed_packet[8], 63, "CONNECT-IP must decrement IPv4 TTL");
        assert_eq!(ipv4_header_checksum(&echoed_packet[..20]), 0, "reply IPv4 header checksum must be valid");
        eprintln!("[rust] Received reverse-direction echo #{} ({} bytes)", i + 1, echoed_packet.len());"""
if source.count(echo_anchor) != 1:
    raise SystemExit("Pinned connect-ip-rs echo assertion layout changed; review before adapting.")
source = source.replace(echo_anchor, echo_assertions)
test_file.write_text(source, encoding="utf-8")
