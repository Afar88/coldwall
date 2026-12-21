"""Coldwall's shell and CI entry point."""

import argparse
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from . import __version__
from .audit import encode, verify_log
from .policy import Policy
from .scanner import Report, read_limited, scan_artifact, scan_environment, scan_pins


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="coldwall", description="Bittensor validator safeguards")
    parser.add_argument("--version", action="version", version=__version__)
    subs = parser.add_subparsers(dest="command", required=True)
    scan = subs.add_parser("scan", help="Check pins, environment metadata or an artifact")
    target = scan.add_mutually_exclusive_group(required=True)
    target.add_argument("file", type=Path, nargs="?", help="pin list, .whl, .zip or .tar.gz")
    target.add_argument("--installed", action="store_true", help="metadata only, not provenance")
    proof = scan.add_mutually_exclusive_group()
    proof.add_argument("--pypi", action="store_true", help="fetch and verify the PyPI proof")
    proof.add_argument("--provenance", type=Path, help="verify a detached PyPI bundle offline")
    scan.add_argument("--json", action="store_true")

    demo = subs.add_parser("demo", help="Replay synthetic scenarios in a disposable signer")
    demo.add_argument("--json", action="store_true")
    demo.add_argument("--audit", type=Path, help="save the signed JSONL events to a new file")
    verify = subs.add_parser("verify", help="Verify a JSONL audit trail and signatures")
    verify.add_argument("file", type=Path)
    verify.add_argument("--head", help="compare with an independently retained head hash")
    vault = subs.add_parser("vault", help="Start a disposable Unix-socket signer")
    vault.add_argument("directory", type=Path, help="new or empty private directory")
    vault.add_argument("--policy", type=Path, required=True)
    serve = subs.add_parser("serve", help="Run the local demo console (requires [server])")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    return parser


def _scan(args: argparse.Namespace) -> Report:
    path = args.file
    if path and path.name.endswith((".whl", ".tar.gz", ".zip")):
        return scan_artifact(path, proof=args.provenance, online=args.pypi)
    if args.pypi or args.provenance:
        raise ValueError("provenance options require a distribution archive")
    if args.installed:
        return scan_environment()
    return scan_pins(read_limited(path, 256 * 1024).decode("utf-8"))


def _show_report(report: Report, as_json: bool) -> int:
    if as_json:
        print(encode(report.to_dict()).decode())
    else:
        print(f"{report.verdict}  {report.target!a} · {report.scope} · {report.checked} checked")
        if report.sha256:
            print(f"  SHA-256: {report.sha256}")
        else:
            print("  Metadata only. Artifact bytes and publisher not verified.")
        if report.publisher:
            print(f"  Verified publisher: {report.publisher}")
        for finding in report.findings:
            print(f"  {finding.rule}: {finding.message}")
    return {"PASS": 0, "REVIEW": 1, "BLOCK": 2}[report.verdict]


def _demo(args: argparse.Namespace) -> None:
    from .demo import replay

    result = replay()
    if args.audit:
        with args.audit.open("xb") as output:
            for event in result["events"]:
                output.write(encode(event) + b"\n")
    if args.json:
        print(encode(result).decode())
        return
    print("COLDWALL   Testnet snapshot · disposable Ed25519 hotkey · no broadcast")
    packages = result["packages"]
    for name, label in (("wheel", "Synthetic wallet update"), ("typo", "Lookalike pin")):
        report = packages[name]
        print(f"{report['verdict']:8} {label}: {', '.join(f['rule'] for f in report['findings'])}")
    print(f"VERIFIED SDK attestation: {packages['receipt']['publisher']}")
    for event in result["events"]:
        entry = event["entry"]
        status = "SIGNED" if entry["allowed"] else "DENIED"
        reason = entry["reason"] if entry["rule"] != "weights" else "40/35/25 split verified."
        print(f"{status:8} {entry['action']}: {reason}")
    print(f"VERIFIED Audit chain · head {result['head']}")


def main() -> int:
    args = _parser().parse_args()
    try:
        if args.command == "scan":
            return _show_report(_scan(args), args.json)
        if args.command == "demo":
            _demo(args)
        elif args.command == "verify":
            rows = read_limited(args.file, 64 << 20).splitlines()
            head = verify_log([json.loads(row) for row in rows], args.head)
            print(f"VERIFIED {len(rows)} events · head {head}")
            if not args.head:
                print("No trusted head supplied; completeness and origin not established.")
        elif args.command == "vault":
            from .vault import run

            run(args.directory, Policy.load(args.policy))
        elif args.command == "serve":
            try:
                import uvicorn

                from .server import app
            except ImportError as exc:
                raise RuntimeError("install Coldwall with the [server] extra") from exc
            uvicorn.run(app, host=args.host, port=args.port)
        return 0
    except KeyboardInterrupt:
        return 130
    except InvalidSignature:
        print("ERROR: invalid signature", file=sys.stderr)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, RecursionError) as exc:
        print(f"ERROR: {str(exc)!a}", file=sys.stderr)
    return 2
