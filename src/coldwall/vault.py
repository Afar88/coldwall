"""Single-writer signer daemon. No coldkey, private-key import/export, SDK or network client."""

import argparse
import json
import os
import socketserver
import stat
import time
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .audit import Ledger, encode, public_hex
from .policy import Guard, Policy
from .wire import ss58

MAX_FRAME = 16384


class Vault:
    def __init__(self, directory: Path, policy: Policy):
        self._key = Ed25519PrivateKey.generate()
        public = public_hex(self._key)
        self.guard = Guard(policy, ss58(bytes.fromhex(public)))
        self.ledger = Ledger(directory / "audit.jsonl", policy, public)

    def handle(self, request: dict) -> dict:
        if request == {"op": "public"}:
            return {**self.ledger.identity, "policy": self.guard.policy.to_dict()}
        decision = self.guard.decide(request)
        signature = self._key.sign(decision.payload) if decision.payload is not None else None
        # Don't return a signature unless the corresponding event is durably recorded.
        return self.ledger.record(request, decision, signature)


def _unique_pairs(pairs: list[tuple]) -> dict:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate key")
    return data


class _Handler(socketserver.StreamRequestHandler):
    timeout = 2

    def _read_frame(self) -> bytes:
        deadline = time.monotonic() + self.timeout
        buf = bytearray()
        while len(buf) <= MAX_FRAME:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("request deadline exceeded")
            self.connection.settimeout(remaining)
            chunk = self.connection.recv(MAX_FRAME + 1 - len(buf))
            if not chunk:
                break
            nl = chunk.find(b"\n")
            if nl != -1:
                buf.extend(chunk[: nl + 1])
                return bytes(buf)
            buf.extend(chunk)
        raise ValueError("frame")

    def handle(self) -> None:
        try:
            frame = self._read_frame()
            if len(frame) > MAX_FRAME or not frame.endswith(b"\n"):
                raise ValueError("frame")
            request = json.loads(frame, object_pairs_hook=_unique_pairs)
            if not isinstance(request, dict) or any(
                type(value) not in (str, int) for value in request.values()
            ):
                raise ValueError("only flat requests are supported")
            response = self.server.vault.handle(request)
        except (ValueError, TypeError, RecursionError):
            response = {"error": "Invalid request"}
        except OSError:
            response = {"error": "Signer unavailable"}
        try:
            self.wfile.write(encode(response) + b"\n")
        except OSError:
            pass


def run(directory: Path, policy: Policy) -> None:
    os.umask(0o077)
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("signer directory must be private and owned by this user (0700)")
    address = directory / "signer.sock"
    if len(os.fsencode(address)) >= 104:
        raise ValueError("socket path too long; use a shorter private directory")
    with socketserver.UnixStreamServer(str(address), _Handler) as server:
        try:
            address.chmod(0o600)
            server.vault = Vault(directory, policy)
            with closing(server.vault.ledger):
                print(f"Ready: {address}", flush=True)
                server.serve_forever()
        finally:
            address.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--policy", type=Path)
    args = parser.parse_args()
    try:
        run(args.directory, Policy.load(args.policy) if args.policy else Policy())
    except KeyboardInterrupt:
        pass
