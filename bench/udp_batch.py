"""Compare Linux UDP receive sizes with isolated, alternating loopback runs."""
import json
import signal
import statistics
import subprocess
import tempfile
from pathlib import Path
from compare_udp import benchmark, free_port, write_zig_config


def main():
    binary = Path("zig-out-fast/bin").resolve()
    rates = {1: [], 8: []}
    for run in range(5):
        for size in ([1, 8] if run % 2 == 0 else [8, 1]):
            with tempfile.TemporaryDirectory(prefix="zot-batch-") as temp:
                root = Path(temp)
                subprocess.run([binary / "zopentracker", "init", "--data-dir", root, "--plaintext"],
                               check=True, capture_output=True, timeout=15)
                config = root / "tracker.json"
                port = free_port()
                write_zig_config(config, port, 4)
                value = json.loads(config.read_text())
                value["udp"]["receive_batch_size"] = size
                config.write_text(json.dumps(value))
                result = benchmark(
                    "Linux batch", [str(binary / "zopentracker"), "--config", str(config)],
                    root / "tracker.log", binary / "zopentracker-loadgen",
                    port, 32768, 200000, 1024, 32768, 64, 1, 1, signal.SIGTERM,
                )
                rates[size].append(result["median_rate"])
                print(size, result, flush=True)
    for size, samples in rates.items():
        print(size, samples, statistics.median(samples))


if __name__ == "__main__":
    main()
