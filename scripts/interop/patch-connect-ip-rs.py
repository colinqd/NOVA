#!/usr/bin/env python3
"""Adapt a pinned connect-ip-rs interop test to NOVA's pinned Go CONNECT-IP proxy."""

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
        .args([
            "run",
            "./cmd/interop-proxy",
            "127.0.0.1:0",
        ])
        .arg(cert_dir.join("cert.pem"))
        .arg(cert_dir.join("key.pem"))
        .current_dir(&go_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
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
test_file.write_text(source[:start] + replacement + source[end:], encoding="utf-8")
