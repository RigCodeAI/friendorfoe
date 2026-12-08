#!/usr/bin/env python3
"""Measure the pauses between page views in human-labelled web sessions.

Input is the Zenodo record 10.5281/zenodo.3477932, "Web robot detection -
Server logs" (CC BY 4.0): one month of requests to a university library
search engine, with sessions labelled human or robot by the authors.

    fit_human_pauses.py <public_v2.json> <simple_features.csv>

The raw log carries no session id, and the ids in the labelled file are not
log keys. A session is rebuilt here as the requests that share an IP and a
user agent, split wherever the client is silent for longer than
SESSION_GAP_S. With a 30-minute gap every one of the 67,352 labelled sessions
has a rebuilt session with exactly its request count, duration and total
bytes, so a rebuilt session takes the label of the labelled session with that
fingerprint. Fingerprints that carry both labels are left out.

A "page view" is a request that is not a page asset and not an AJAX call.
The pause is the time from one page view to the next in the same session.
Timestamps have one-second resolution.
"""

import csv
import json
import math
import sys
from collections import defaultdict
from datetime import datetime, timezone

SESSION_GAP_S = 30 * 60
ASSET_PREFIXES = ("/themes/", "/cache/", "/Cover/", "/AJAX/", "/favicon", "/robots")
ASSET_SUFFIXES = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".eot", ".txt")


def parse_ts(raw):
    return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


def is_page_view(resource):
    path = resource.split("?", 1)[0]
    lower = path.lower()
    return not (path.startswith(ASSET_PREFIXES) or lower.endswith(ASSET_SUFFIXES))


def read_log(path):
    """Yield (bytes, client, ts, method, resource) for every record."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip().rstrip(",")
            if not line.startswith('"'):
                continue
            key, _, body = line.partition('":')
            try:
                rec = json.loads(body)
                size = rec.get("bytes", "0")
                yield (
                    int(size) if size.isdigit() else 0,
                    (rec["ip"], rec["useragent"]),
                    parse_ts(rec["timestamp"]),
                    rec.get("method", ""),
                    rec.get("resource", ""),
                )
            except (ValueError, KeyError):
                continue


def quantile(sorted_xs, p):
    return sorted_xs[min(len(sorted_xs) - 1, int(len(sorted_xs) * p))]


def describe(name, xs):
    xs = sorted(xs)
    if not xs:
        print(f"{name}: none")
        return
    qs = " ".join(f"p{int(p * 100)}={quantile(xs, p):g}" for p in (0.01, 0.05, 0.25, 0.5, 0.75, 0.95, 0.99))
    print(f"{name}: n={len(xs)} {qs}")


def main():
    log_path, features_path = sys.argv[1], sys.argv[2]
    labels = {}
    with open(features_path, newline="") as fh:
        for row in csv.DictReader(fh):
            fingerprint = (
                int(float(row["NUMBER_OF_REQUESTS"])),
                int(float(row["TOTAL_DURATION"])),
                int(float(row["DATA"])),
            )
            labels.setdefault(fingerprint, set()).add(row["ROBOT"] == "1")

    by_client = defaultdict(list)
    total = 0
    for key, client, ts, method, resource in read_log(log_path):
        by_client[client].append((ts, key, method, resource))
        total += 1
    print(f"requests read: {total}; clients (ip, user agent): {len(by_client)}; labelled fingerprints: {len(labels)}")

    pauses = {False: [], True: []}
    write_dwells = {False: [], True: []}
    sessions = {False: 0, True: 0}
    unlabelled = conflicting = 0
    per_session_min_pause = []
    for requests in by_client.values():
        requests.sort()
        start = 0
        for i in range(1, len(requests) + 1):
            if i < len(requests) and requests[i][0] - requests[i - 1][0] <= SESSION_GAP_S:
                continue
            session = requests[start:i]
            start = i
            fingerprint = (
                len(session),
                int(session[-1][0] - session[0][0]),
                sum(size for _, size, _, _ in session),
            )
            found = set(labels.get(fingerprint, ()))
            if not found:
                unlabelled += 1
                continue
            if len(found) > 1:
                conflicting += 1
                continue
            robot = found.pop()
            sessions[robot] += 1
            views = [(ts, method) for ts, _, method, res in session if is_page_view(res)]
            gaps = [b[0] - a[0] for a, b in zip(views, views[1:])]
            pauses[robot].extend(gaps)
            if not robot and gaps:
                per_session_min_pause.append(min(gaps))
            # Time from the previous request of any kind to each POST.
            for prev, cur in zip(session, session[1:]):
                if cur[2] == "POST":
                    write_dwells[robot].append(cur[0] - prev[0])

    print(f"rebuilt sessions: human {sessions[False]}, robot {sessions[True]}, "
          f"unlabelled {unlabelled}, conflicting labels {conflicting}")
    for robot, name in ((False, "human"), (True, "robot")):
        describe(f"{name} pause between page views (s)", pauses[robot])
        describe(f"{name} time before a POST (s)", write_dwells[robot])
    describe("human shortest pause in a session (s)", per_session_min_pause)

    human = pauses[False]
    if human:
        zero = sum(1 for g in human if g < 1)
        positive = [g for g in human if g >= 1]
        logs = [math.log(g) for g in positive]
        mu = sum(logs) / len(logs)
        sigma = math.sqrt(sum((x - mu) ** 2 for x in logs) / len(logs))
        print(f"human pauses under one second: {zero} of {len(human)} ({100 * zero / len(human):.1f}%)")
        print(f"lognormal fit to human pauses of 1 s or more: median {math.exp(mu) * 1000:.0f} ms, sigma {sigma:.2f}")
        for cut in (1, 2, 3, 5):
            share = sum(1 for g in human if g <= cut) / len(human)
            print(f"  human pauses of {cut} s or less: {100 * share:.1f}%")


if __name__ == "__main__":
    main()
