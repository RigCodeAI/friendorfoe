"""Prepare local JSONL from approved, application-projected HTTP events."""

import argparse
import hashlib
import hmac
import ipaddress
from pathlib import Path
import secrets

from corpus import rows, encode, recordings, require, text


def project(raw, key):
    def alias(value):
        require(text(value), "missing local identity")
        return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()[:32]

    lines = []
    for row in rows(raw):
        sid = alias(row["session_id"])
        if row["type"] == "session":
            # Only synthetic identity aliases supplied by the application survive.
            item = dict(
                type="session",
                session_id=sid,
                recording_id=alias(row["recording_id"]),
                client_ip=str(
                    ipaddress.IPv6Address(
                        (0x20010DB8 << 96) | int(alias(row["client_ip"])[:24], 16)
                    )
                ),
            )
            if "principal_alias" in row:
                item["headers"] = {"X-Client-Cert": row["principal_alias"]}
        else:
            require(row["type"] == "request", "expected HTTP request")
            require(
                not any(
                    row.get(k) for k in ("req_body", "resp_body", "query", "resp_bytes")
                ),
                "use projected fields only",
            )
            item = {k: row[k] for k in ("type", "ts_ms", "method", "status")}
            item.update(
                session_id=sid,
                path=row["safe_path"],
                query=row.get("safe_query", ""),
                req_body=row.get("safe_request", ""),
                resp_body=row["safe_response"],
            )
            require(
                "?" not in item["path"] and "#" not in item["path"],
                "separate path and query",
            )
            item["resp_bytes"] = len(item["resp_body"].encode())
            require(
                item["resp_bytes"] == row["original_response_bytes"],
                "projection changed byte count",
            )
        lines.append(encode(item))
    result = "\n".join(lines) + "\n"
    require(recordings(result, blind=True), "empty capture")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    output = project(args.source.read_text(), secrets.token_bytes(32))
    with args.destination.open("x") as stream:
        stream.write(output)
