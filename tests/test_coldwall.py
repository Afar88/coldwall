"""Tests for Coldwall's package gate, wire encoding, policy signer, audit ledger, and server."""

import gzip
import io
import json
import tarfile
import time
import zipfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from fastapi.testclient import TestClient

from coldwall import advisories, audit, demo, policy, proxy, scanner, wire
from coldwall.server import app

TESTS = Path(__file__).parent


def _make_wheel(members: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_pins_block_known_incidents_and_lookalikes():
    report = scanner.scan_pins("bittensor==6.12.2\nbittensor-wallet==4.0.2\nbitensor==1.0.0\n")
    rules = {f.rule for f in report.findings}
    assert report.verdict == "BLOCK"
    assert {advisories.LEGACY.code, advisories.WALLET.code, advisories.LOOKALIKE.code} <= rules


def test_pins_require_exact_pin_and_reject_empty_or_unpinned():
    assert scanner.scan_pins("bittensor>=11.0.0").verdict == "BLOCK"
    assert scanner.scan_pins("# comment only\n").verdict == "BLOCK"
    assert scanner.scan_pins("bittensor==11.3.16#not-a-comment\n").verdict == "BLOCK"
    clean = scanner.scan_pins("\ufeffbittensor==11.3.16 # pinned\n")
    assert clean.verdict == "PASS"
    assert clean.checked == 1


def test_pins_flag_near_typosquat_for_review():
    report = scanner.scan_pins("bittensorx==1.0.0")
    assert report.verdict == "REVIEW"
    assert any(f.rule == "LOOKALIKE" for f in report.findings)


def test_artifact_blocks_path_traversal_and_symlinks():
    bad_zip = _make_wheel({"../escape.py": b"print(1)"})
    assert scanner.inspect_distribution("demo-1.0.0-py3-none-any.whl", bad_zip).verdict == "BLOCK"

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        link = tarfile.TarInfo("demo-1.0.0/link.py")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
    assert scanner.inspect_distribution("demo-1.0.0.tar.gz", tar_buf.getvalue()).verdict == "BLOCK"


def test_artifact_blocks_metadata_mismatch_and_unattended_transfer():
    wheel = _make_wheel(
        {
            "demo-1.0.0.dist-info/METADATA": "Metadata-Version: 2.3\nName: other\nVersion: 1.0.0\n\n",
            "demo/app.py": "send(transfer_all=True, prompt=False)\n",
        }
    )
    report = scanner.inspect_distribution("demo-1.0.0-py3-none-any.whl", wheel)
    rules = {f.rule for f in report.findings}
    assert "IDENTITY" in rules
    assert "UNATTENDED_TRANSFER" in rules
    assert report.verdict == "BLOCK"


def test_synthetic_wheel_and_sdk_receipt():
    packages = demo.package_checks()
    assert packages["wheel"]["verdict"] == "BLOCK"
    assert packages["typo"]["verdict"] == "BLOCK"
    assert packages["receipt"]["publisher"].startswith("RaoFoundation/subtensor/")


def test_wire_roundtrip_and_noncanonical_rejection():
    call = wire.weight_call(17, [7, 19, 42], [40, 35, 25], version_key=1)
    vote = wire.decode_vote(call)
    assert (vote.netuid, vote.uids, vote.weights, vote.mechanism) == (17, [7, 19, 42], [40, 35, 25], False)

    mech = wire.weight_call(17, [7, 19, 42], [40, 35, 25], version_key=1, mechanism=True)
    assert wire.decode_vote(mech).mechanism is True

    with pytest.raises(ValueError):
        wire.decode_vote(call + b"\x00")
    with pytest.raises(ValueError):
        wire.decode_vote(b"\x05\x00" + call[2:])


def test_wire_matches_bittensor_v11_sdk_for_both_weight_calls_and_http():
    pytest.importorskip("bittensor")
    from bittensor import http_auth
    from bittensor._transport.codec import RuntimeCodec
    from bittensor._transport.extrinsics import attach_signature, prepare_extrinsic

    meta = gzip.decompress((TESTS / "testnet-8712632.scale.gz").read_bytes())
    codec = RuntimeCodec(meta, spec_version=wire.SPEC, transaction_version=wire.TX_VERSION)

    with proxy.disposable_vault() as wallet:
        for nonce, mech in enumerate((False, True)):
            params = {
                "netuid": 17,
                "dests": [7, 19, 42],
                "weights": [40, 35, 25],
                "version_key": 1,
                **({"mecid": 0} if mech else {}),
            }
            call = codec.compose_call(
                "SubtensorModule", "set_mechanism_weights" if mech else "set_weights", params
            )
            unsigned = prepare_extrinsic(
                codec,
                call,
                address=wallet.ss58_address,
                public_key=wallet.public_key,
                crypto_type=0,
                era={"period": 64, "current": wire.SNAPSHOT_HEIGHT},
                nonce=nonce,
                genesis_hash="0x" + wire.TESTNET_GENESIS.hex(),
                era_block_hash="0x" + wire.SNAPSHOT_HASH,
            )
            assert unsigned.call_data == wire.weight_call(
                17, [7, 19, 42], [40, 35, 25], mechanism=mech
            )
            assert unsigned.payload == wire.signing_payload(unsigned.call_data, nonce)
            sig = wallet.sign_unsigned_extrinsic(unsigned)
            signed = attach_signature(codec, unsigned, sig)
            assert signed.signer_address == wallet.ss58_address

        receiver = wallet.policy["receiver"]
        headers = http_auth.sign(
            wallet, method="POST", path="/score", body=b'{"ok":true}', receiver_ss58=receiver
        )
        caller = http_auth.verify(
            headers,
            b'{"ok":true}',
            method="POST",
            path="/score",
            self_hotkey_ss58=receiver,
            expected_crypto_type=0,
        )
        assert caller.hotkey_ss58 == wallet.ss58_address


def test_policy_yaml_and_guard_rejections():
    loaded = policy.Policy.load(TESTS.parent / "examples" / "validator.yaml")
    assert loaded == policy.Policy()

    with proxy.disposable_vault() as wallet:
        # 100% concentration blocked
        denied = wallet.request(demo.vote_request(17, (100, 0, 0), nonce=1))
        assert denied["entry"]["allowed"] is False
        assert denied["entry"]["rule"] == "share"

        # Wrong subnet blocked
        wrong_sub = wallet.request(demo.vote_request(18, (40, 35, 25), nonce=2))
        assert wrong_sub["entry"]["rule"] == "subnet"

        # Payload tampering blocked
        tampered = demo.vote_request(17, (40, 35, 25), nonce=3)
        tampered["payload"] = "00" * 32
        assert wallet.request(tampered)["entry"]["rule"] == "binding"

        # Valid vote signed once, replay blocked
        good = demo.vote_request(17, (40, 35, 25), nonce=4)
        ok = wallet.request(good)
        assert ok["entry"]["allowed"] is True
        replay_ev = wallet.request(good)
        assert replay_ev["entry"]["rule"] == "replay"

        # Stale HTTP nonce blocked
        old_payload = wire.http_payload(
            wallet.ss58_address,
            wallet.policy["receiver"],
            wallet.policy["route"],
            b"{}",
            nonce=time.time_ns() - 60_000_000_000,
        )
        assert wallet.request({"op": "http", "payload": old_payload.hex()})["entry"]["rule"] == "stale"


def test_audit_log_detects_tampering(tmp_path):
    result = demo.replay()
    events = result["events"]
    head = audit.verify_log(events, result["head"])
    assert head == result["head"]

    log_file = tmp_path / "audit.jsonl"
    log_file.write_bytes(b"".join(audit.encode(ev) + b"\n" for ev in events))
    count, file_head = audit.verify_log_file(log_file, result["head"])
    assert count == len(events)
    assert file_head == result["head"]

    tampered = json.loads(json.dumps(events))
    tampered[0]["entry"]["reason"] = "modified"
    with pytest.raises((ValueError, InvalidSignature)):
        audit.verify_log(tampered)

    with pytest.raises(ValueError):
        audit.verify_log(events, "0" * 64)


def test_server_endpoints_and_security_headers():
    client = TestClient(app)

    home = client.get("/")
    assert home.status_code == 200
    assert "Coldwall" in home.text
    assert home.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in home.headers["content-security-policy"]

    console = client.get("/console")
    assert console.status_code == 200
    assert "Security Console" in console.text

    pol = client.get("/api/policy")
    assert pol.status_code == 200
    assert pol.json()["policy"]["netuid"] == 17
    assert pol.headers["cache-control"] == "no-store"

    vote_bad = client.post("/api/vote", json={"netuid": 17, "weights": [100, 0, 0]})
    assert vote_bad.status_code == 200
    assert vote_bad.json()["events"][0]["entry"]["allowed"] is False

    vote_ok = client.post("/api/vote", json={"netuid": 17, "weights": [40, 35, 25]})
    assert vote_ok.status_code == 200
    assert vote_ok.json()["events"][0]["entry"]["allowed"] is True

    pins = client.post("/api/pins", json={"pins": "bitensor==1.0.0\nbittensor==11.3.16\n"})
    assert pins.status_code == 200
    assert pins.json()["verdict"] == "BLOCK"

    assert client.post("/api/vote", content="not-json", headers={"content-type": "text/plain"}).status_code == 415
    assert client.post("/api/vote", json={"netuid": 17, "weights": [40, 35, 25], "extra": 1}).status_code == 422
