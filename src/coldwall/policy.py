"""Operator configuration is loaded by the daemon, never supplied by a signing client."""

import re
import time
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from . import wire


class _StrictLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise ValueError("duplicate policy field")
        return mapping


@dataclass(frozen=True)
class Policy:
    role: str = "validator"
    netuid: int = 17
    allowed_uids: tuple[int, ...] = (7, 19, 42)
    max_share_bps: int = 4000
    version_key: int = 1
    receiver: str = wire.ss58(bytes([42]) * 32)
    route: str = "/score"
    max_per_minute: int = 60
    checkpoint_height: int = wire.SNAPSHOT_HEIGHT
    checkpoint_hash: str = wire.SNAPSHOT_HASH

    def __post_init__(self):
        if self.role not in ("validator", "miner"):
            raise ValueError("role must be validator or miner")
        for name, minimum, maximum in (
            ("netuid", 1, 65535),
            ("max_share_bps", 1, 10000),
            ("version_key", 0, 2**53 - 1),
            ("max_per_minute", 1, 10000),
            ("checkpoint_height", 1, 2**32 - 1),
        ):
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"invalid policy field: {name}")
        if not isinstance(self.allowed_uids, tuple) or not 1 <= len(self.allowed_uids) <= 256:
            raise ValueError("expected 1–256 allowed UIDs")
        if any(type(uid) is not int or not 0 <= uid <= 65535 for uid in self.allowed_uids):
            raise ValueError("invalid UID")
        if len(set(self.allowed_uids)) != len(self.allowed_uids):
            raise ValueError("duplicate allowed UID")
        if len(self.allowed_uids) * self.max_share_bps < 10000:
            raise ValueError("no possible distribution under this cap")
        if not wire.valid_address(self.receiver):
            raise ValueError("invalid receiver SS58")
        if not isinstance(self.route, str) or not re.fullmatch(r"/[A-Za-z0-9_-]{1,64}", self.route):
            raise ValueError("expected a single HTTP route")
        if not isinstance(self.checkpoint_hash, str) or not re.fullmatch(
            r"[0-9a-f]{64}", self.checkpoint_hash
        ):
            raise ValueError("invalid checkpoint hash")

    @classmethod
    def load(cls, path: Path) -> "Policy":
        try:
            data = yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)
            if not isinstance(data, dict) or set(data) != set(cls.__dataclass_fields__):
                raise ValueError("all policy fields required, no extra fields allowed")
            if not isinstance(data["allowed_uids"], list):
                raise TypeError("allowed_uids must be a list")
            data["allowed_uids"] = tuple(data["allowed_uids"])
            return cls(**data)
        except (TypeError, yaml.YAMLError) as exc:
            raise ValueError("invalid policy file") from exc

    def to_dict(self) -> dict:
        return {**asdict(self), "allowed_uids": list(self.allowed_uids)}

    def check_vote(self, vote: wire.Vote) -> tuple[str, str] | None:
        if self.role != "validator":
            return "role", "Only a validator may sign weights."
        if vote.netuid != self.netuid:
            return "subnet", f"Subnet {vote.netuid} is outside the policy for subnet {self.netuid}."
        if vote.version_key != self.version_key:
            return "version", "The subnet version key does not match."
        if len(set(vote.uids)) != len(vote.uids):
            return "duplicate", "A miner UID may appear only once."
        if not set(vote.uids).issubset(self.allowed_uids):
            return "recipient", "One or more miner UIDs are not approved."
        total = sum(vote.weights)
        if not total:
            return "empty", "An all-zero weight vector is not permitted."
        for uid, weight in zip(vote.uids, vote.weights, strict=True):
            if weight * 10000 > self.max_share_bps * total:
                return "share", (
                    f"UID {uid} would receive {weight / total:.2%} of this vote. "
                    f"The operator limit is {self.max_share_bps / 100:g}%."
                )
        return None


@dataclass(frozen=True)
class Decision:
    action: str
    rule: str
    reason: str
    payload: bytes | None = None

    @property
    def allowed(self) -> bool:
        return self.payload is not None


class Guard:
    """One guard per hotkey. The socket server serializes checks and signing."""

    def __init__(self, policy: Policy, address: str):
        self.policy = policy
        self.address = address
        self._recent: deque[float] = deque()
        self._latest_weight_nonce = -1
        self._http_nonces: set[int] = set()

    def decide(self, request: dict) -> Decision:
        try:
            op = request.get("op")
            if op in ("export", "transfer", "unstake", "swap_coldkey"):
                return Decision(op, "forbidden", "The signer exposes no such operation.")
            if op == "vote" and set(request) == {"op", "call", "nonce", "payload"}:
                return self._vote(request)
            if op == "http" and set(request) == {"op", "payload"}:
                return self._http(bytes.fromhex(request["payload"]))
        except (ValueError, TypeError):
            pass
        return Decision("unknown", "format", "Unsupported operation or malformed request.")

    def _allow(self, action: str, rule: str, reason: str, payload: bytes) -> Decision:
        now = time.monotonic()
        while self._recent and self._recent[0] <= now - 60:
            self._recent.popleft()
        if len(self._recent) >= self.policy.max_per_minute:
            return Decision(action, "rate", "Per-minute signing budget exhausted.")
        self._recent.append(now)
        return Decision(action, rule, reason, payload)

    def _vote(self, request: dict) -> Decision:
        call = bytes.fromhex(request["call"])
        vote = wire.decode_vote(call)
        action = "set_mechanism_weights" if vote.mechanism else "set_weights"
        p = self.policy
        nonce = request["nonce"]
        payload = wire.signing_payload(call, nonce, p.checkpoint_height, p.checkpoint_hash)
        if payload != bytes.fromhex(request["payload"]):
            return Decision(
                action, "binding", "Signing bytes do not match the approved call and checkpoint."
            )
        if rejection := p.check_vote(vote):
            return Decision(action, *rejection)
        if nonce <= self._latest_weight_nonce:
            return Decision(action, "replay", "Weight nonce already used or stale.")
        result = self._allow(
            action, "weights", "Subnet, recipients and weight distribution approved.", payload
        )
        if result.allowed:
            self._latest_weight_nonce = nonce
        return result

    def _http(self, payload: bytes) -> Decision:
        path, nonce, sender, receiver = wire.parse_http(payload)
        if sender != self.address or receiver != self.policy.receiver or path != self.policy.route:
            return Decision(
                "btauth/1", "scope", "Sender, receiver or HTTP route is outside policy."
            )
        now = time.time_ns()
        cutoff = now - 10_000_000_000
        if not cutoff <= nonce <= now + 2_000_000_000:
            return Decision("btauth/1", "stale", "Request is outside the freshness window.")
        self._http_nonces = {n for n in self._http_nonces if n >= cutoff}
        if nonce in self._http_nonces:
            return Decision("btauth/1", "replay", "HTTP nonce already signed.")
        result = self._allow(
            "btauth/1", "request", f"POST {path} for the pinned receiver.", payload
        )
        if result.allowed:
            self._http_nonces.add(nonce)
        return result
