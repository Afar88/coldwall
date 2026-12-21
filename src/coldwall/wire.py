"""Small, pinned subset of the v11 Bittensor wire formats. No SDK in the signer."""

import hashlib
import re
import struct
import time
from dataclasses import dataclass

import base58

TESTNET_GENESIS = bytes.fromhex("8f9cf856bf558a14440e75569c9e58594757048d7b3a84b5d25f6bd978263105")
SNAPSHOT_HASH = "98a5bc372a53b560d914cb7602f3c08999ca0cc20ac762138526af99ec7d6b78"
SNAPSHOT_HEIGHT = 8_712_632
SPEC = 601
TX_VERSION = 3
SET_WEIGHTS = b"\x07\x00"
SET_MECHANISM_WEIGHTS = b"\x07\x77"


def ss58(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise ValueError("not a 32-byte public key")
    account = bytes([42]) + public_key
    check = hashlib.blake2b(b"SS58PRE" + account).digest()[:2]
    return base58.b58encode(account + check).decode("ascii")


def valid_address(value: str) -> bool:
    if not isinstance(value, str) or not 46 <= len(value) <= 49:
        return False
    try:
        return ss58(base58.b58decode(value)[1:-2]) == value
    except ValueError:
        return False


def compact(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < 1 << 30:
        raise ValueError("unsupported compact integer")
    if value < 64:
        return bytes([value << 2])
    if value < 16384:
        return struct.pack("<H", value << 2 | 1)
    return struct.pack("<I", value << 2 | 2)


def _vector(numbers: list[int]) -> bytes:
    return compact(len(numbers)) + struct.pack(f"<{len(numbers)}H", *numbers)


def weight_call(
    netuid: int,
    uids: list[int],
    weights: list[int],
    version_key: int = 1,
    *,
    mechanism: bool = False,
) -> bytes:
    prefix = SET_MECHANISM_WEIGHTS if mechanism else SET_WEIGHTS
    return (
        prefix
        + struct.pack("<H", netuid)
        + (b"\x00" if mechanism else b"")
        + _vector(uids)
        + _vector(weights)
        + struct.pack("<Q", version_key)
    )


@dataclass(frozen=True)
class Vote:
    netuid: int
    uids: list[int]
    weights: list[int]
    version_key: int
    mechanism: bool


def decode_vote(data: bytes) -> Vote:
    """Decode exactly one supported call. Refuse wrappers, extra bytes and noncanonical lengths."""
    if data[:2] not in (SET_WEIGHTS, SET_MECHANISM_WEIGHTS) or len(data) < 14:
        raise ValueError("unsupported call")
    mechanism = data[:2] == SET_MECHANISM_WEIGHTS
    netuid = int.from_bytes(data[2:4], "little")
    offset = 5 if mechanism else 4

    def vector() -> list[int]:
        nonlocal offset
        if offset >= len(data):
            raise ValueError("missing vector")
        width = 1 << (data[offset] & 3)
        count = int.from_bytes(data[offset : offset + width], "little") >> 2
        offset += width
        if width > 2 or not 1 <= count <= 256 or offset + 2 * count > len(data):
            raise ValueError("invalid vector")
        values = list(struct.unpack_from(f"<{count}H", data, offset))
        offset += count * 2
        return values

    uids, weights = vector(), vector()
    if len(uids) != len(weights) or len(data) != offset + 8:
        raise ValueError("length mismatch")
    version_key = int.from_bytes(data[offset:], "little")
    if data != weight_call(netuid, uids, weights, version_key, mechanism=mechanism):
        raise ValueError("noncanonical or alternate mechanism")
    return Vote(netuid, uids, weights, version_key, mechanism)


def signing_payload(
    call: bytes, nonce: int, height: int = SNAPSHOT_HEIGHT, block_hash: str = SNAPSHOT_HASH
) -> bytes:
    """Reconstruct the SDK's zero-tip, 64-block mortal payload under a trusted checkpoint."""
    era = struct.pack("<H", ((height % 64) << 4) | 5)
    extra = era + compact(nonce) + b"\x00\x00"  # no tip; CheckMetadataHash disabled
    additional = (
        struct.pack("<II", SPEC, TX_VERSION) + TESTNET_GENESIS + bytes.fromhex(block_hash) + b"\x00"
    )
    raw = call + extra + additional
    return hashlib.blake2b(raw, digest_size=32).digest() if len(raw) > 256 else raw


def http_payload(
    sender: str, receiver: str, path: str, body: bytes, nonce: int | None = None
) -> bytes:
    fields = (
        "btauth/1",
        "ed25519",
        "POST",
        path,
        hashlib.sha256(body).hexdigest(),
        str(time.time_ns() if nonce is None else nonce),
        sender,
        receiver,
    )
    return "\n".join(fields).encode("ascii")


def parse_http(payload: bytes) -> tuple[str, int, str, str]:
    version, scheme, method, path, digest, nonce, sender, receiver = payload.decode("ascii").split(
        "\n"
    )
    if (version, scheme, method) != ("btauth/1", "ed25519", "POST"):
        raise ValueError("unsupported protocol")
    if not re.fullmatch("[a-f0-9]{64}", digest) or not re.fullmatch("[1-9][0-9]{18}", nonce):
        raise ValueError("invalid body commitment or timestamp")
    return path, int(nonce), sender, receiver
