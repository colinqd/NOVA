#!/usr/bin/env python3
"""Limit the pinned masque-rs E2E client to RFC 9298 tests for this interop run."""

from pathlib import Path
import os

repo = Path(os.environ["MASQUE_RS_DIR"])
test_file = repo / "tests" / "e2e" / "masque-e2e" / "src" / "main.rs"
source = test_file.read_text(encoding="utf-8")

old = '''    let tests: &[(&str, fn(&str, &str) -> Result<()>)] = &[
        ("connect_udp_happy_path", test_connect_udp_happy_path),
        ("connect_udp_policy_deny", test_connect_udp_policy_deny),
        ("connect_udp_bad_uri", test_connect_udp_bad_uri),
        ("non_connect_404", test_non_connect_404),
        ("connect_ip_handshake", test_connect_ip_handshake),
        ("connect_ip_round_trip", test_connect_ip_round_trip),
    ];'''

new = '''    let tests: &[(&str, fn(&str, &str) -> Result<()>)] = &[
        ("connect_udp_happy_path", test_connect_udp_happy_path),
        ("connect_udp_policy_deny", test_connect_udp_policy_deny),
        ("connect_udp_bad_uri", test_connect_udp_bad_uri),
        ("non_connect_404", test_non_connect_404),
    ];'''

if source.count(old) != 1:
    raise SystemExit("Pinned masque-rs E2E test list changed; review before adapting.")
test_file.write_text(source.replace(old, new), encoding="utf-8")
