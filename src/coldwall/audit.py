"""Append-only application log with signed links. A retained head anchors the complete run."""

import hashlib
import json
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .policy import Decision, Policy

ZERO = "0" * 64


def encode(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(value: object) -> str:
    return hashlib.sha256(encode(value)).hexdigest()


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes_raw().hex()


class Ledger:
    def __init__(self, path: Path, policy: Policy, hotkey: str):
        self.path = path
        self._audit_key = Ed25519PrivateKey.generate()
        self.identity = {
            "audit_key": public_hex(self._audit_key),
            "hotkey": hotkey,
            "policy_hash": digest(policy.to_dict()),
        }
        self.index = 0
        self.head = ZERO
        self._failed = False
        self._fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL, 0o600)

    def close(self) -> None:
        os.close(self._fd)

    def record(self, request: dict, decision: Decision, signature: bytes | None) -> dict:
        if self._failed:
            raise OSError("audit log unavailable")
        entry = {
            **self.identity,
            "index": self.index + 1,
            "previous": self.head,
            "time_ms": time.time_ns() // 1_000_000,
            "request_hash": digest(request),
            "action": decision.action,
            "rule": decision.rule,
            "reason": decision.reason,
            "allowed": decision.allowed,
            "payload": decision.payload.hex() if decision.payload is not None else None,
            "signature": signature.hex() if signature is not None else None,
        }
        head = digest(entry)
        event = {
            "entry": entry,
            "hash": head,
            "seal": self._audit_key.sign(bytes.fromhex(head)).hex(),
        }
        line = encode(event) + b"\n"
        self._failed = True
        if os.write(self._fd, line) != len(line):
            raise OSError("short audit write")
        os.fsync(self._fd)
        self._failed = False
        self.index += 1
        self.head = head
        return event


def verify_event(event: dict, identity: dict) -> None:
    if set(event) != {"entry", "hash", "seal"}:
        raise ValueError("unexpected audit format")
    entry = event["entry"]
    if any(entry[field] != identity[field] for field in ("audit_key", "hotkey", "policy_hash")):
        raise ValueError("signer or policy changed")
    if event["hash"] != digest(entry):
        raise ValueError("record digest mismatch")
    audit_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(identity["audit_key"]))
    audit_key.verify(bytes.fromhex(event["seal"]), bytes.fromhex(event["hash"]))
    if entry["allowed"] is True:
        hotkey = Ed25519PublicKey.from_public_bytes(bytes.fromhex(identity["hotkey"]))
        hotkey.verify(bytes.fromhex(entry["signature"]), bytes.fromhex(entry["payload"]))
    elif (
        entry["allowed"] is not False
        or entry["signature"] is not None
        or entry["payload"] is not None
    ):
        raise ValueError("invalid denial")


def verify_log(events, head: str | None = None) -> str:
    identity = None
    previous = ZERO
    index = 0
    for index, event in enumerate(events, 1):
        entry = event["entry"]
        if identity is None:
            identity = entry
        if entry["index"] != index or entry["previous"] != previous:
            raise ValueError("broken audit chain")
        verify_event(event, identity)
        previous = event["hash"]
    if index == 0:
        raise ValueError("empty audit log")
    if head is not None and head != previous:
        raise ValueError("retained head mismatch")
    return previous


def verify_log_file(path: Path, head: str | None = None) -> tuple[int, str]:
    if not path.is_file():
        raise ValueError("expected a regular file")
    count = 0

    def _iter():
        nonlocal count
        with path.open("rb") as stream:
            for line in stream:
                if len(line) > 65536:
                    raise ValueError("audit event exceeds line size limit")
                count += 1
                yield json.loads(line)

    head_hash = verify_log(_iter(), head)
    return count, head_hash
