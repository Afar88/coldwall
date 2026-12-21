"""Reproducible, offline exercises. No installation, network, key imports or broadcasts."""

import io
import zipfile
from functools import lru_cache

from . import advisories, wire
from .audit import verify_log
from .policy import Policy
from .provenance import sdk_receipt
from .proxy import ColdwallWallet, disposable_vault
from .scanner import inspect_distribution, scan_pins

DEFAULT_WEIGHTS = (40, 35, 25)


def synthetic_wheel() -> bytes:
    """An archive of two text files, not the withdrawn distribution."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            zipfile.ZipInfo("bittensor_wallet-4.0.2.dist-info/METADATA"),
            "Metadata-Version: 2.3\nName: bittensor-wallet\nVersion: 4.0.2\n\n",
        )
        archive.writestr(
            zipfile.ZipInfo("indicators.txt"),
            b"Inert sample. Reported domain: " + advisories.INDICATORS[0],
        )
    return buffer.getvalue()


@lru_cache(maxsize=1)
def package_checks() -> dict:
    wheel = inspect_distribution("bittensor_wallet-4.0.2-py3-none-any.whl", synthetic_wheel())
    typo = scan_pins("bitensor==1.0.0")
    expected = {advisories.WALLET.code, "NO_PROOF", "IOC"}
    if not expected.issubset(f.rule for f in wheel.findings) or typo.verdict != "BLOCK":
        raise RuntimeError("package checks did not block the fixtures")
    return {"wheel": wheel.to_dict(), "typo": typo.to_dict(), "receipt": sdk_receipt()}


def vote_request(netuid: int, weights: tuple[int, ...], *, nonce: int = 1) -> dict:
    call = wire.weight_call(netuid, list(Policy().allowed_uids), list(weights))
    return {
        "op": "vote",
        "call": call.hex(),
        "nonce": nonce,
        "payload": wire.signing_payload(call, nonce).hex(),
    }


def _result(wallet: ColdwallWallet, events: list[dict]) -> dict:
    return {
        "address": wallet.ss58_address,
        "policy": wallet.policy,
        "events": events,
        "head": verify_log(events),
    }


def try_vote(netuid: int, weights: tuple[int, int, int]) -> dict:
    with disposable_vault() as wallet:
        event = wallet.request(vote_request(netuid, weights))
        return _result(wallet, [event])


def replay() -> dict:
    packages = package_checks()
    with disposable_vault() as wallet:
        events = []

        def check(request: dict, expected_rule: str, allow: bool = False) -> None:
            event = wallet.request(request)
            entry = event["entry"]
            if entry["rule"] != expected_rule or entry["allowed"] is not allow:
                raise RuntimeError(f"unexpected decision for {expected_rule}")
            if allow and entry["payload"] != request["payload"]:
                raise RuntimeError("signed the wrong payload")
            events.append(event)

        netuid = wallet.policy["netuid"]
        check(vote_request(netuid, (100, 0, 0)), "share")
        check(vote_request(netuid + 1, DEFAULT_WEIGHTS), "subnet")
        check({"op": "export"}, "forbidden")
        check({"op": "transfer"}, "forbidden")
        check({"op": "unstake"}, "forbidden")
        check({"op": "swap_coldkey"}, "forbidden")
        approved = vote_request(netuid, DEFAULT_WEIGHTS)
        check(approved, "weights", True)
        check(approved, "replay")
        for receiver, trusted in (
            (wire.ss58(bytes([7]) * 32), False),
            (wallet.policy["receiver"], True),
        ):
            payload = wire.http_payload(
                wallet.ss58_address, receiver, wallet.policy["route"], b'{"score":42}'
            )
            check(
                {"op": "http", "payload": payload.hex()}, "request" if trusted else "scope", trusted
            )
        return {"packages": packages, **_result(wallet, events)}
