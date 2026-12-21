"""A Bittensor v11 Signer client. Only public data crosses the socket."""

import json
import select
import socket
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .audit import digest, encode, verify_event
from .wire import ss58


class Denied(PermissionError):
    pass


class ColdwallWallet:
    crypto_type = 0  # ordinary Ed25519
    ss58_format = 42

    def __init__(self, path: str | Path):
        self.path = str(path)
        self.identity = self._send({"op": "public"})
        self.policy = self.identity["policy"]
        if digest(self.policy) != self.identity["policy_hash"]:
            raise ValueError("policy mismatch")
        self.public_key = bytes.fromhex(self.identity["hotkey"])
        self.ss58_address = ss58(self.public_key)

    def _send(self, request: dict) -> dict:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(self.path)
            client.sendall(encode(request) + b"\n")
            with client.makefile("rb") as stream:
                response = json.loads(stream.readline(16385))
        if "error" in response:
            raise ValueError(response["error"])
        return response

    def request(self, request: dict) -> dict:
        event = self._send(request)
        verify_event(event, self.identity)
        if event["entry"]["request_hash"] != digest(request):
            raise ValueError("response does not match the request")
        return event

    def _sign(self, request: dict) -> bytes:
        entry = self.request(request)["entry"]
        if not entry["allowed"]:
            raise Denied(entry["reason"])
        if entry["payload"] != request["payload"]:
            raise ValueError("signed payload mismatch")
        return bytes.fromhex(entry["signature"])

    def sign(self, payload: bytes) -> bytes:
        """The SDK raw signing interface only accepts scoped btauth/1 messages."""
        return self._sign({"op": "http", "payload": payload.hex()})

    def sign_unsigned_extrinsic(self, unsigned) -> bytes:
        if unsigned.public_key != self.public_key or unsigned.crypto_type != self.crypto_type:
            raise Denied("unsigned extrinsic is for a different signer")
        return self._sign(
            {
                "op": "vote",
                "call": unsigned.call_data.hex(),
                "nonce": unsigned.nonce,
                "payload": unsigned.payload.hex(),
            }
        )


@contextmanager
def disposable_vault(policy: Path | None = None) -> Iterator[ColdwallWallet]:
    with tempfile.TemporaryDirectory(prefix="cw-", dir="/tmp") as tmp:
        command = [sys.executable, "-E", "-P", "-m", "coldwall.vault", tmp]
        if policy:
            command += ["--policy", str(policy.resolve())]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL) as child:
            try:
                if not select.select([child.stdout], [], [], 10)[
                    0
                ] or not child.stdout.readline().startswith(b"Ready:"):
                    raise RuntimeError("signer failed to start")
                yield ColdwallWallet(Path(tmp) / "signer.sock")
            finally:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
