"""Run the release benchmarks one process at a time on macOS or Linux."""

import resource
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(binary, *args):
    if binary not in ("eval_performance", "fleet_cost"):
        raise ValueError("unknown benchmark")
    subprocess.run([ROOT / "target/release" / binary, *args], check=True)
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print("peak_mib=%.2f" % (rss / (1048576 if sys.platform == "darwin" else 1024)))


if __name__ == "__main__":
    if len(sys.argv) > 1:
        run(*sys.argv[1:])
    else:
        for mode in ("pipeline", "window", "shared", "sessions"):
            subprocess.run(
                [sys.executable, __file__, "eval_performance", mode], check=True
            )
        subprocess.run([sys.executable, __file__, "fleet_cost"], check=True)
