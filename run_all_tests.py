from __future__ import annotations

import subprocess
import sys


def main() -> int:
    cmds = [
        [sys.executable, "-m", "tests.test_phase2_assertions"],
        [sys.executable, "-m", "tests.test_phase25_assertions"],
    ]
    for cmd in cmds:
        print(f"Running: {' '.join(cmd)}")
        proc = subprocess.run(cmd)
        if proc.returncode != 0:
            return proc.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())