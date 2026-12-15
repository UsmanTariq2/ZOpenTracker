#!/usr/bin/env python3
"""HTTP/3 + post-quantum TLS integration test for a ZOpenTracker executable.

Needs: python3, the `openssl` CLI (3.5+ for X25519MLKEM768) and a `curl`
whose `curl -V` lists HTTP3. Nothing is downloaded or pip-installed.

Verifies:
  * HTTP/3 announce, scrape and 404 semantics match HTTPS (TCP);
  * the announcing peer's address comes from the QUIC UDP path;
  * HTTPS responses advertise h3 with Alt-Svc;
  * TCP TLS negotiates X25519MLKEM768 first and falls back to X25519;
  * QUIC negotiates X25519MLKEM768;
  * fallback: with the h3 UDP port taken, or http3.enabled=false, the
    tracker still serves HTTPS and stops advertising Alt-Svc.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.parse

INFO_HASH = bytes(range(1, 21))
PEER_A = b"-ZT0001-aaaaaaaaaaaa"
PEER_B = b"-ZT0001-bbbbbbbbbbbb"


def q(raw: bytes) -> str:
    return urllib.parse.quote_from_bytes(raw, safe="")


def announce_path(peer_id: bytes, port: int) -> str:
    return (
        f"/announce?info_hash={q(INFO_HASH)}&peer_id={q(peer_id)}&port={port}"
        "&uploaded=0&downloaded=0&left=100&compact=1&event=started"
    )


def curl(args: list[str], url: str) -> tuple[int, str, bytes, str]:
    """Returns (exit code, response headers, body, verbose stderr)."""
    with tempfile.NamedTemporaryFile() as headers, tempfile.NamedTemporaryFile() as body:
        result = subprocess.run(
            ["curl", "-sS", "-v", "-k", "--max-time", "5", "-D", headers.name,
             "-o", body.name, *args, url],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return (
            result.returncode,
            pathlib.Path(headers.name).read_text(errors="replace"),
            pathlib.Path(body.name).read_bytes(),
            result.stderr,
        )


def s_client_group(port: int, groups: str, extra: list[str] | None = None) -> str:
    result = subprocess.run(
        ["openssl", "s_client", "-connect", f"[::1]:{port}", "-groups", groups,
         "-servername", "localhost", "-alpn", "http/1.1", *(extra or [])],
        input="",
        capture_output=True,
        text=True,
        timeout=15,
    )
    output = result.stdout + result.stderr
    match = re.search(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key): ([A-Za-z0-9_-]+)", output)
    if match is None:
        raise AssertionError(f"no negotiated group in s_client output:\n{output}")
    return match.group(1)


def write_config(directory: pathlib.Path, name: str, tcp_port: int,
                 admin_port: int, http3: dict,
                 management_port: int | None = None) -> pathlib.Path:
    config = {
        "version": 2,
        "network": {
            "mode": "dual_stack",
            "bind": "::",
            "tracker_tcp_port": tcp_port,
            "tracker_udp_port": tcp_port,
            "tcp_workers": 2,
        },
        "tracker_tcp": {
            "transport": "tls",
            "tls": {
                "certificate_chain_file": str(directory / "cert.pem"),
                "private_key_file": str(directory / "key.pem"),
                "minimum_version": "tls1_2",
            },
        },
        "http3": http3,
        "udp": {"workers": 1},
        "admin": {"enabled": True, "bind": "::1", "port": admin_port},
    }
    if management_port is not None:
        config["management"] = {
            "remote_enabled": True,
            "bind": "::",
            "port": management_port,
            "tls": {
                "certificate_chain_file": str(directory / "cert.pem"),
                "private_key_file": str(directory / "key.pem"),
                "minimum_version": "tls1_3",
                "max_concurrent_handshakes": 16,
            },
        }
    path = directory / name
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


class Tracker:
    def __init__(self, executable: pathlib.Path, config: pathlib.Path, port: int):
        self.port = port
        self.process = subprocess.Popen(
            [str(executable), "--config", str(config)],
            cwd=config.parent,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        deadline = time.monotonic() + 10
        while True:
            if self.process.poll() is not None:
                raise RuntimeError(f"tracker exited:\n{self.process.communicate()[0]}")
            code, headers, _, _ = curl([], f"https://[::1]:{port}/healthz")
            if code == 0 and headers.startswith("HTTP/1.1"):
                return
            if time.monotonic() > deadline:
                raise RuntimeError("HTTPS listener did not become ready")
            time.sleep(0.1)

    def stop(self) -> str:
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        output = self.process.communicate()[0]
        if self.process.returncode not in (0, -signal.SIGTERM):
            raise RuntimeError(f"tracker exited with {self.process.returncode}:\n{output}")
        return output


def lan_ipv4() -> str | None:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))  # no packet is sent for UDP connect
        address = probe.getsockname()[0]
    except OSError:
        return None
    finally:
        probe.close()
    return None if address.startswith("127.") else address


def alt_svc(headers: str) -> str | None:
    for line in headers.splitlines():
        if line.lower().startswith("alt-svc:"):
            return line.split(":", 1)[1].strip()
    return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", required=True)
    parser.add_argument("--port", type=int, default=17969)
    parser.add_argument("--admin-port", type=int, default=19190)
    args = parser.parse_args()
    executable = pathlib.Path(args.executable).resolve()
    for tool in ("openssl", "curl"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"{tool} is required")
    if "HTTP3" not in subprocess.run(["curl", "-V"], capture_output=True, text=True).stdout:
        print("SKIP: curl lacks HTTP3 support")
        return

    tcp_port = args.port
    h3_port = tcp_port + 1
    with tempfile.TemporaryDirectory(prefix="zopentracker-h3-") as raw:
        directory = pathlib.Path(raw)
        initialized = subprocess.run(
            [str(executable), "init", "--data-dir", str(directory), "--plaintext"],
            check=True, capture_output=True, text=True, timeout=15,
        )
        token_match = re.search(r"admin token \(show once\): ([0-9a-f]{64})",
                                initialized.stdout + initialized.stderr)
        if token_match is None:
            raise AssertionError("bootstrap omitted administrator token")
        token = token_match.group(1)

        def make_certificate(common_name: str) -> None:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                 "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(directory / "key.pem"),
                 "-out", str(directory / "cert.pem"), "-days", "1", "-subj",
                 f"/CN={common_name}", "-addext", "subjectAltName=DNS:localhost,IP:::1"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
            )

        make_certificate("localhost")
        management_port = tcp_port + 3

        # --- 1. HTTP/3 enabled -------------------------------------------
        config = write_config(directory, "h3.json", tcp_port, args.admin_port,
                              {"enabled": True, "port": h3_port}, management_port)
        tracker = Tracker(executable, config, tcp_port)
        try:
            code, headers, body, _ = curl([], f"https://[::1]:{tcp_port}/healthz")
            advertised = alt_svc(headers)
            if advertised != f'h3=":{h3_port}"; ma=86400':
                raise AssertionError(f"missing/wrong Alt-Svc on HTTPS: {headers!r}")
            if not headers.startswith("HTTP/1.1 404"):
                raise AssertionError(f"unexpected HTTPS status: {headers!r}")

            h3 = f"https://[::1]:{h3_port}"
            code, headers, body, verbose = curl(["--http3-only"], h3 + announce_path(PEER_A, 6881))
            if code != 0 or not headers.startswith("HTTP/3 200"):
                raise AssertionError(f"h3 announce failed ({code}): {headers!r}\n{verbose}")
            if b"8:intervali" not in body or alt_svc(headers) is not None:
                raise AssertionError(f"unexpected h3 announce response: {headers!r} {body!r}")
            if "X25519MLKEM768" not in verbose:
                raise AssertionError(f"QUIC did not negotiate X25519MLKEM768:\n{verbose}")

            # Loopback peers are never published, so prove the policy address
            # comes from the QUIC UDP path with the host's LAN IPv4 (if any):
            # announce A over h3 from it, then B over HTTPS must list A there.
            lan = lan_ipv4()
            peer_check = "skipped (no non-loopback IPv4)"
            if lan is not None:
                code, headers, body, verbose = curl(
                    ["--http3-only"], f"https://{lan}:{h3_port}" + announce_path(PEER_A, 6881))
                if code != 0:
                    raise AssertionError(f"h3 announce over IPv4 failed: {verbose}")
                code, headers, body, _ = curl([], f"https://{lan}:{tcp_port}" + announce_path(PEER_B, 6882))
                expected = socket.inet_aton(lan) + (6881).to_bytes(2, "big")
                if expected not in body:
                    raise AssertionError(f"h3 peer address not taken from UDP path: {body!r}")
                peer_check = f"verified via {lan}"

            # Same semantics: scrape and unknown paths over both transports.
            scrape = f"/scrape?info_hash={q(INFO_HASH)}"
            _, h3_headers, h3_body, _ = curl(["--http3-only"], h3 + scrape)
            _, tcp_headers, tcp_body, _ = curl([], f"https://[::1]:{tcp_port}" + scrape)
            if h3_body != tcp_body or b"8:completei" not in h3_body:
                raise AssertionError(f"scrape differs: h3={h3_body!r} tcp={tcp_body!r}")
            _, h3_headers, h3_body, _ = curl(["--http3-only"], h3 + "/healthz")
            if not h3_headers.startswith("HTTP/3 404") or h3_body != b"not found\n":
                raise AssertionError(f"h3 404 differs: {h3_headers!r} {h3_body!r}")

            # Alt-Svc driven upgrade: curl learns h3 from the HTTPS response.
            cache = directory / "altsvc.txt"
            curl(["--alt-svc", str(cache)], f"https://localhost:{tcp_port}/healthz")
            code, headers, _, _ = curl(
                ["--alt-svc", str(cache), "--resolve", f"localhost:{tcp_port}:::1",
                 "--resolve", f"localhost:{h3_port}:::1"],
                f"https://localhost:{tcp_port}/healthz",
            )
            altsvc_upgrade = headers.startswith("HTTP/3")

            # PQ hybrid on TCP TLS, classical fallback, TLS 1.2 policy.
            if (group := s_client_group(tcp_port, "X25519MLKEM768:X25519")) != "X25519MLKEM768":
                raise AssertionError(f"TCP TLS negotiated {group}, expected X25519MLKEM768")
            if (group := s_client_group(tcp_port, "X25519")) != "X25519":
                raise AssertionError(f"TCP TLS X25519 fallback negotiated {group}")
            if (group := s_client_group(tcp_port, "X25519:P-256", ["-tls1_2"])) not in ("X25519",):
                raise AssertionError(f"TLS 1.2 ECDHE negotiated {group}")

            # Remote management: same JSON over HTTPS and HTTP/3, Alt-Svc on
            # the management port, and a TLS reload issued over HTTP/3 that
            # the QUIC listener then serves.
            auth = ["-H", f"Authorization: Bearer {token}"]
            mgmt_tcp = f"https://[::1]:{management_port}/admin/v1/health"
            mgmt_h3 = f"https://[::1]:{management_port}/admin/v1/health"
            _, tcp_headers, tcp_body, _ = curl(auth, mgmt_tcp)
            if alt_svc(tcp_headers) != f'h3=":{management_port}"; ma=86400':
                raise AssertionError(f"management Alt-Svc wrong: {tcp_headers!r}")
            code, h3_headers, h3_body, verbose = curl(["--http3-only", *auth], mgmt_h3)
            if code != 0 or not h3_headers.startswith("HTTP/3 200") or h3_body != tcp_body:
                raise AssertionError(f"management over h3 failed: {h3_headers!r} {h3_body!r}\n{verbose}")
            _, h3_headers, _, _ = curl(["--http3-only"], mgmt_h3)
            if not h3_headers.startswith("HTTP/3 401"):
                raise AssertionError(f"unauthenticated h3 management not rejected: {h3_headers!r}")
            make_certificate("reloaded")
            code, h3_headers, h3_body, verbose = curl(
                ["--http3-only", *auth, "-X", "POST", "-H", "Content-Type: application/json",
                 "-H", "Idempotency-Key: h3-tls-reload", "--data", "{}"],
                f"https://[::1]:{management_port}/admin/v1/tls-reload",
            )
            if not h3_headers.startswith("HTTP/3 200"):
                raise AssertionError(f"tls-reload over h3 failed: {h3_headers!r} {h3_body!r}")
            deadline = time.monotonic() + 3
            while True:
                _, _, _, verbose = curl(["--http3-only"], h3 + "/healthz")
                if "CN=reloaded" in verbose:
                    break
                if time.monotonic() > deadline:
                    raise AssertionError(f"QUIC listener kept the old certificate:\n{verbose}")
                time.sleep(0.1)
            _, _, _, verbose = curl([], f"https://[::1]:{tcp_port}/healthz")
            if "CN=reloaded" not in verbose:
                raise AssertionError("TCP TLS listener kept the old certificate")
        finally:
            log = tracker.stop()
        for expected_log in ("HTTP/3 tracker ready", "HTTP/3 management ready",
                             "HTTP/3 certificate reloaded"):
            if expected_log not in log:
                raise AssertionError(f"missing log {expected_log!r}:\n{log}")

        # --- 2. Runtime fallback: UDP port already taken ------------------
        blocker = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        blocker.bind(("::", h3_port))
        try:
            tracker = Tracker(executable, config, tcp_port)
            try:
                code, headers, _, _ = curl([], f"https://[::1]:{tcp_port}/healthz")
                if not headers.startswith("HTTP/1.1 404") or alt_svc(headers) is not None:
                    raise AssertionError(f"fallback HTTPS wrong: {headers!r}")
                code, headers, body, _ = curl([], f"https://[::1]:{tcp_port}" + announce_path(PEER_A, 6881))
                if b"8:intervali" not in body:
                    raise AssertionError(f"fallback announce failed: {body!r}")
            finally:
                log = tracker.stop()
            if "HTTP/3 tracker listener unavailable" not in log:
                raise AssertionError(f"no fallback warning:\n{log}")
        finally:
            blocker.close()

        # --- 3. Disabled by configuration ---------------------------------
        config = write_config(directory, "off.json", tcp_port, args.admin_port,
                              {"enabled": False})
        tracker = Tracker(executable, config, tcp_port)
        try:
            _, headers, _, _ = curl([], f"https://[::1]:{tcp_port}/healthz")
            if alt_svc(headers) is not None:
                raise AssertionError("Alt-Svc advertised with http3 disabled")
            code, _, _, _ = curl(["--http3-only", "--max-time", "2"], f"https://[::1]:{h3_port}/healthz")
            if code == 0:
                raise AssertionError("h3 served with http3 disabled")
        finally:
            tracker.stop()

    print(
        "POSIX HTTP/3 passed: h3 announce/scrape/404 parity, UDP peer address, "
        "management over h3, TLS reload on QUIC+TCP, "
        "Alt-Svc, QUIC + TCP X25519MLKEM768, X25519 and TLS 1.2 fallback, "
        f"busy-port runtime fallback, config disable (peer address: {peer_check}; "
        f"alt-svc upgrade: {altsvc_upgrade})"
    )


if __name__ == "__main__":
    main()
