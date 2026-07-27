#!/usr/bin/env python3
"""Bounded live private-UDP accounting throughput and latency benchmark."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import signal
import socket
import sqlite3
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path


PROTOCOL_ID = 0x41727101980
PASSKEY = "11" * 32
URL_DATA = f"/{PASSKEY}/announce"
RESULT = re.compile(
    r"\((?P<rate>\d+)/s\), "
    r"p50<=(?P<p50>\d+)us p95<=(?P<p95>\d+)us p99<=(?P<p99>\d+)us"
)


def executable(value: str) -> Path:
    path = Path(value).resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"executable not found: {path}")
    return path


def free_port() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as tcp:
        tcp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        tcp.bind(("::1", 0))
        port = int(tcp.getsockname()[1])
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp:
            udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            udp.bind(("::1", port))
        return port


def wait_udp(process: subprocess.Popen[bytes], port: int) -> None:
    request = struct.pack(">QII", PROTOCOL_ID, 0, 0x10203040)
    deadline = time.monotonic() + 8.0
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
        client.settimeout(0.2)
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(
                    f"tracker exited during startup with {process.returncode}"
                )
            client.sendto(request, ("::1", port))
            try:
                response, _ = client.recvfrom(64)
            except TimeoutError:
                continue
            if len(response) == 16 and response[:8] == struct.pack(
                ">II", 0, 0x10203040
            ):
                return
    raise RuntimeError("tracker did not answer BEP 15 connect within 8 seconds")


def initialize(
    tracker: Path,
    root: Path,
    port: int,
    workers: int,
    queue_capacity: int,
) -> tuple[Path, Path]:
    data = root / "data"
    subprocess.run(
        [str(tracker), "init", "--data-dir", str(data), "--plaintext"],
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=15,
    )
    config_path = data / "zopentracker.json"
    database_path = data / "zopentracker.db"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config["network"] = {
        "mode": "ipv6_only",
        "bind": "::1",
        "tracker_tcp_port": port,
        "tracker_udp_port": port,
        "tcp_backlog": 128,
        "tcp_workers": 1,
        "max_connections": 128,
        "header_timeout_seconds": 2,
        "write_timeout_seconds": 2,
        "shutdown_grace_seconds": 10,
    }
    config["tracker"] = {
        "shards": 64,
        "max_swarms": 16,
        "max_peers": 100_000,
        "max_peers_per_swarm": 64_000,
        "max_sessions": 100_000,
        "max_sessions_per_swarm": 64_000,
        "max_endpoints_per_session": 4,
        "max_endpoints_per_family": 2,
        "max_numwant": 1,
        "announce_interval_seconds": 1800,
        "peer_timeout_seconds": 2700,
        "empty_swarm_timeout_seconds": 86400,
        "auto_register_public": False,
    }
    config["private"] = {
        "enabled": True,
        "allow_insecure_plaintext": True,
        "allow_udp_bep41_announce": True,
    }
    config["udp"] = {
        "connection_slice_seconds": 60,
        "workers": workers,
        "receive_buffer_bytes": 4 * 1024 * 1024,
        "send_buffer_bytes": 4 * 1024 * 1024,
    }
    config["admin"] = {"enabled": False}
    config["rate_limits"] = {"enabled": False}
    config["accounting"].update(
        {
            "queue_capacity": queue_capacity,
            "maximum_batch": 4096,
            "commit_interval_milliseconds": 100,
            "database_busy_timeout_milliseconds": 100,
            "wal_checkpoint_bytes": 64 * 1024 * 1024,
            "wal_checkpoint_interval_seconds": 60,
        }
    )
    config_path.write_text(
        json.dumps(config, indent=2) + "\n", encoding="utf-8"
    )

    digest = hashlib.sha256(PASSKEY.encode("ascii")).digest()
    with sqlite3.connect(database_path) as database:
        database.execute(
            "INSERT INTO users(id,name,created_at) VALUES(1,'benchmark',1)"
        )
        database.execute(
            "INSERT INTO tracker_credentials("
            "id,user_id,scope,digest,created_at,not_before"
            ") VALUES(1,1,'udp_tracker',?,1,1)",
            (digest,),
        )
        database.execute(
            "INSERT INTO tracker_groups(id,name,enabled,hot_slot) "
            "VALUES(1,'benchmark',1,0)"
        )
        database.execute(
            "INSERT INTO user_groups(user_id,group_id) VALUES(1,1)"
        )
        database.execute(
            "INSERT INTO torrents("
            "id,info_hash,size_bytes,access,enabled,created_at,updated_at"
            ") VALUES(1,zeroblob(20),1,'private',1,1,1)"
        )
        database.execute(
            "INSERT INTO torrent_groups(torrent_id,group_id) VALUES(1,1)"
        )
    return config_path, database_path


def ledger_rows(database_path: Path) -> int:
    with sqlite3.connect(database_path, timeout=1.0) as database:
        return int(
            database.execute(
                "SELECT count(*) FROM accounting_ledger"
            ).fetchone()[0]
        )


def wait_durable(
    process: subprocess.Popen[bytes],
    database_path: Path,
    target: int,
    deadline_seconds: float = 20.0,
) -> None:
    deadline = time.monotonic() + deadline_seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"tracker exited while draining with {process.returncode}"
            )
        if ledger_rows(database_path) >= target:
            return
        time.sleep(0.02)
    raise RuntimeError(
        f"accounting ledger did not reach {target}; got {ledger_rows(database_path)}"
    )


def load(
    loadgen: Path,
    port: int,
    requests: int,
    peers: int,
    start: int,
    window: int,
) -> tuple[int, int, int, int, str]:
    command = [
        str(loadgen),
        "--port",
        str(port),
        "--requests",
        str(requests),
        "--swarms",
        "1",
        "--peers",
        str(peers),
        "--start",
        str(start),
        "--window",
        str(window),
        "--url-data",
        URL_DATA,
    ]
    completed = subprocess.run(
        command,
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=45,
    )
    output = completed.stdout.decode("utf-8", errors="replace").strip()
    if completed.returncode != 0:
        raise RuntimeError(
            f"load generator exited with {completed.returncode}: {output}"
        )
    match = RESULT.search(output)
    if match is None:
        raise RuntimeError(f"could not parse load-generator output: {output}")
    return (
        int(match.group("rate")),
        int(match.group("p50")),
        int(match.group("p95")),
        int(match.group("p99")),
        output,
    )


def stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if hasattr(signal, "SIGTERM"):
        process.send_signal(signal.SIGTERM)
    else:
        process.terminate()
    try:
        process.wait(timeout=12)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tracker", required=True, type=executable)
    parser.add_argument("--loadgen", required=True, type=executable)
    parser.add_argument("--requests", type=int, default=100_000)
    parser.add_argument("--peers", type=int, default=32_768)
    parser.add_argument("--window", type=int, default=64)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--queue-capacity", type=int, default=4096)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--pid-file", type=Path)
    args = parser.parse_args()
    if (
        not 1 <= args.requests <= 1_000_000
        or not 1 <= args.peers <= 64_000
        or not 1 <= args.window <= 256
        or not 1 <= args.workers <= 64
        or args.queue_capacity < 64
        or args.queue_capacity > 65_536
        or args.queue_capacity & (args.queue_capacity - 1)
        or not 1 <= args.runs <= 15
    ):
        raise SystemExit("invalid bounded benchmark argument")

    port = free_port()
    rates: list[int] = []
    durable_rates: list[float] = []
    p50s: list[int] = []
    p95s: list[int] = []
    p99s: list[int] = []
    with tempfile.TemporaryDirectory(
        prefix="zopentracker-private-accounting-"
    ) as temporary:
        root = Path(temporary)
        config_path, database_path = initialize(
            args.tracker,
            root,
            port,
            args.workers,
            args.queue_capacity,
        )
        log_path = root / "tracker.log"
        with log_path.open("wb") as log:
            process = subprocess.Popen(
                [str(args.tracker), "--config", str(config_path)],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            if args.pid_file is not None:
                args.pid_file.write_text(
                    f"{process.pid}\n", encoding="ascii"
                )
            try:
                wait_udp(process, port)
                load(
                    args.loadgen,
                    port,
                    args.peers,
                    args.peers,
                    0,
                    args.window,
                )
                expected_rows = args.peers
                wait_durable(process, database_path, expected_rows)

                start = args.peers
                for run in range(1, args.runs + 1):
                    durable_started = time.monotonic()
                    rate, p50, p95, p99, output = load(
                        args.loadgen,
                        port,
                        args.requests,
                        args.peers,
                        start,
                        args.window,
                    )
                    expected_rows += args.requests
                    wait_durable(process, database_path, expected_rows)
                    durable_elapsed = time.monotonic() - durable_started
                    durable_rate = args.requests / durable_elapsed
                    rates.append(rate)
                    durable_rates.append(durable_rate)
                    p50s.append(p50)
                    p95s.append(p95)
                    p99s.append(p99)
                    print(
                        f"run {run}: {output}; durable={durable_rate:.0f}/s"
                    )
                    start += args.requests
            except Exception:
                log.flush()
                stop(process)
                tracker_log = log_path.read_text(
                    encoding="utf-8", errors="replace"
                )
                if tracker_log:
                    print("tracker log:", tracker_log)
                raise
            finally:
                stop(process)
                if args.pid_file is not None:
                    args.pid_file.unlink(missing_ok=True)

        with sqlite3.connect(database_path) as database:
            incident_count = int(
                database.execute(
                    "SELECT coalesce(sum(count),0) FROM accounting_incidents"
                ).fetchone()[0]
            )
            wal_checkpoint = database.execute(
                "PRAGMA wal_checkpoint(PASSIVE)"
            ).fetchone()

    print(
        "median: "
        f"accepted={statistics.median(rates):.0f}/s "
        f"durable={statistics.median(durable_rates):.0f}/s "
        f"p50<={statistics.median(p50s):.0f}us "
        f"p95<={statistics.median(p95s):.0f}us "
        f"p99<={statistics.median(p99s):.0f}us"
    )
    print(
        f"accounting incidents={incident_count}; "
        f"final WAL checkpoint={wal_checkpoint}"
    )
    if incident_count != 0:
        raise RuntimeError("benchmark encountered accounting loss incidents")


if __name__ == "__main__":
    main()
