"""Measure three candidate signals offline. Changes nothing in the library.

Reads trace files and prints, per condition, how many sessions each candidate
would mark at a few cut-offs:

  burst   the largest run of requests whose gaps are all at most --burst-gap ms
  dwell   writes (POST/PUT/PATCH/DELETE) sent less than N seconds after the
          request before them
  both    either of the two

Run it on tuning and scripted traces only. Held-out traces are for scoring a
frozen detector, not for choosing cut-offs:

    python3 behavior-bench/analysis/candidate_signals.py \
        behavior-bench/traces/agents/tuning/*.jsonl behavior-bench/traces/synthetic/*.jsonl
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import defaultdict

WRITES = {"POST", "PUT", "PATCH", "DELETE"}


def load(paths):
    sessions = {}
    for path in paths:
        if "/heldout/" in path:
            sys.exit(f"refusing to read a held-out trace: {path}")
        for line in open(path):
            if not line.strip() or line.startswith("#"):
                continue
            row = json.loads(line)
            if row["type"] == "session":
                sessions[row["session_id"]] = {"meta": row, "requests": []}
            else:
                sessions[row["session_id"]]["requests"].append(row)
    return sessions


def features(requests, burst_gap_ms):
    requests = sorted(requests, key=lambda r: r["ts_ms"])
    largest = run = 1 if requests else 0
    dwells = []
    for before, after in zip(requests, requests[1:]):
        gap = after["ts_ms"] - before["ts_ms"]
        run = run + 1 if gap <= burst_gap_ms else 1
        largest = max(largest, run)
        if after["method"] in WRITES:
            dwells.append(gap / 1000.0)
    return largest, dwells


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("traces", nargs="+")
    parser.add_argument("--burst-gap", type=int, default=100, help="largest gap inside a burst, ms")
    parser.add_argument("--bursts", type=int, nargs="+", default=[4, 5, 6, 8])
    parser.add_argument("--dwells", type=float, nargs="+", default=[1.0, 1.5, 2.0, 3.0])
    args = parser.parse_args()

    groups = defaultdict(list)
    for session in load(args.traces).values():
        meta = session["meta"]
        actor = meta.get("actor", "?")
        name = f"{meta['label']:<10} {actor:<6} {meta.get('condition', '?')}"
        groups[name].append(features(session["requests"], args.burst_gap))

    head = f"{'label      actor  condition':<46}{'n':>4}  {'burst med/max':>13}  {'min dwell med':>13}"
    head += "".join(f"  b>={b}" for b in args.bursts) + "".join(f"  d<{d:g}" for d in args.dwells)
    print(f"burst gap {args.burst_gap} ms; b>=N: sessions with a burst of N or more; d<S: sessions with a write under S seconds after the previous request")
    print(head)
    for name in sorted(groups):
        rows = groups[name]
        bursts = [b for b, _ in rows]
        minimums = [min(d) for _, d in rows if d]
        dwell = f"{statistics.median(minimums):.1f}s" if minimums else "no writes"
        line = f"{name:<46}{len(rows):>4}  {statistics.median(bursts):>7.0f}/{max(bursts):<5}  {dwell:>13}"
        line += "".join(f"  {sum(b >= cut for b in bursts):>4}" for cut in args.bursts)
        line += "".join(f"  {sum(1 for _, d in rows if d and min(d) < cut):>{len(f'd<{cut:g}')}}" for cut in args.dwells)
        print(line)

    print("\neither: sessions with a burst of B or more, or a write under S seconds after the previous request")
    combos = [(b, d) for b in args.bursts for d in args.dwells]
    print(f"{'':<50}" + "".join(f"  {f'{b}/{d:g}':>7}" for b, d in combos))
    for name in sorted(groups):
        rows = groups[name]
        cells = "".join(
            f"  {sum(1 for burst, dw in rows if burst >= b or (dw and min(dw) < d)):>7}" for b, d in combos
        )
        print(f"{name:<46}{len(rows):>4}{cells}")


if __name__ == "__main__":
    main()
