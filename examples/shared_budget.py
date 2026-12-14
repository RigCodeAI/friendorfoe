"""Two workers share a limit of three writes. No server or external issuer needed."""

import base64
import hashlib
import hmac
import json
import secrets
import time

from friendorfoe import Detector, seal_policy


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


def demo_token(worker, expires, key):
    # Only the demo plays both roles. In a service, verify a trusted issuer's JWT.
    claims = {
        "sub": worker,
        "act": "agent",
        "principal_scope": "north",
        "fof_task_id": worker,
        "exp": expires,
    }
    header = encode(b'{"alg":"HS256","typ":"JWT"}')
    message = header + b"." + encode(json.dumps(claims).encode())
    signature = hmac.new(key, message, hashlib.sha256).digest()
    return (message + b"." + encode(signature)).decode("ascii")


def make_policy(workers, expires):
    # Either worker alone could spend all three writes.
    limits = dict(
        scope="north",
        operations=["update"],
        expires_at=expires,
        resource_ids=["1", "2", "3", "4"],
        max_mutations=3,
        max_calls=10,
        max_bytes=0,
        max_records=0,
    )
    grants = {"sync": dict(limits, principal_id="sync", delegate_to=workers)}
    for worker in workers:
        grants[worker] = dict(limits, principal_id=worker, parent_task_id="sync")
    return seal_policy(
        json.dumps(
            {
                "policy_name": "customer-sync",
                "task_authorization": {
                    "operations": {
                        "update": {"method": "PATCH", "path": "/customers/{id}"}
                    },
                    "grants": grants,
                },
            }
        )
    )


def main():
    workers = ["alice", "bob"]
    expires = int(time.time()) + 300
    key = secrets.token_bytes(32)
    detector = Detector(make_policy(workers, expires), jwt_secret=key, mode="enforce")
    updates = []
    for number, worker in enumerate(workers * 2, start=1):
        token = demo_token(worker, expires, key)
        path = f"/customers/{number}"
        with detector.check_request(
            "PATCH", path, headers={"Authorization": f"Bearer {token}"}
        ) as check:
            if not check.allowed:
                print(worker, path, check.blocking.reason)
                continue
            updates.append(number)  # The entire simulated handler.
            response = check.check_response(204, b"")
            if not response.allowed:
                raise RuntimeError(response.blocking.reason)
            print(worker, path, "updated")
    print("Customers updated:", updates)


if __name__ == "__main__":
    main()
