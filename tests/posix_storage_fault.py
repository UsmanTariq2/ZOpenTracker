#!/usr/bin/env python3
import argparse
import pathlib
import shutil
import subprocess
import tempfile


def run(command: list[str], expected: int = 0) -> None:
    completed = subprocess.run(command, check=False)
    if completed.returncode != expected:
        raise RuntimeError(
            f"{command[0]} returned {completed.returncode}, expected {expected}"
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", required=True)
    parser.add_argument("--helper", required=True)
    args = parser.parse_args()

    root = pathlib.Path(tempfile.mkdtemp(prefix="zopentracker-storage-fault-"))
    database = root / "zopentracker.db"
    backup = root / "verified.backup"
    try:
        run([args.helper, "interrupt-migration", str(database)], 91)
        run([args.executable, "database", "migrate", "--data-dir", str(root)])
        run([args.executable, "database", "check", "--data-dir", str(root)])
        run([args.helper, "interrupt-write", str(database)], 92)
        run([args.helper, "assert-no-crash-user", str(database)])
        run(
            [
                args.executable,
                "backup",
                "create",
                "--data-dir",
                str(root),
                "--out",
                str(backup),
            ]
        )
        run([args.executable, "backup", "verify", str(backup)])
        print(
            "POSIX storage fault test passed: "
            "migration/write rollback and backup recovery."
        )
    finally:
        shutil.rmtree(root)


if __name__ == "__main__":
    main()
