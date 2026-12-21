# Coldwall

Pre-install package provenance checks and an out-of-process, policy-bound hotkey signer for unattended Bittensor validators.

Built for the **2026 Bittensor Global Hackathon** (Track 2 — Developer Tools & Infrastructure).

## Why Coldwall

Bittensor already provides offline [Polkadot Vault signing](https://www.bittensor.com/docs/guides/vault) for coldkeys, [SDK transaction policies](https://www.bittensor.com/docs/concepts/transactions), and [scoped proxies](https://www.bittensor.com/docs/concepts/advanced). Coldwall complements those controls at a different boundary: **unattended 24/7 validator infrastructure** that continuously runs third-party or frequently updated subnet code near a hotkey.

If a compromised dependency or faulty validator update runs in that process, Coldwall stops it in two independent places:

1. **Pre-install package gate (`coldwall scan`)** — checks exact pins, known compromised releases (`bittensor==6.12.2`, `bittensor-wallet==4.0.2`), typosquats, bounded wheel/sdist archives, and detached PyPI PEP 740 / Sigstore publish attestations pinned to official Bittensor GitHub workflows.
2. **Isolated policy signer (`coldwall vault`)** — keeps the Ed25519 hotkey in a separate Unix-socket daemon with no key export, transfer, unstake, or coldkey operations. Every `set_weights` / `set_mechanism_weights` call and `btauth/1` HTTP request is decoded independently, verified against a pinned chain checkpoint, checked against operator rules (subnet, version key, approved miner UIDs, per-miner concentration cap, freshness, replay, rate limit), signed inside the daemon, and durably appended to a hash-linked, signed JSONL audit ledger.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[server]'
```

Run the offline incident replay in the CLI:

```bash
coldwall demo --audit replay.jsonl
coldwall verify replay.jsonl
```

Start the local landing page (`/`) and interactive Security Console (`/console`):

```bash
coldwall serve
# open http://127.0.0.1:8765/ and http://127.0.0.1:8765/console
```

Start a policy-bound signer daemon directly:

```bash
coldwall vault /tmp/cw-vault --policy examples/validator.yaml
```

Scan pins or a distribution archive:

```bash
coldwall scan requirements.txt
coldwall scan --installed
coldwall scan bittensor-11.3.16-py3-none-any.whl --provenance src/coldwall/data/sdk-provenance.json
```

## Architecture

| Component | Module | Responsibility |
|---|---|---|
| Package gate & advisories | `coldwall.scanner`, `coldwall.advisories`, `coldwall.provenance` | Pin hygiene, typosquat detection, bounded archive inspection, PyPI PEP 740 attestation verification |
| Minimal wire codec | `coldwall.wire` | Pinned Bittensor Testnet v11 SCALE encoding/decoding for `set_weights`, `set_mechanism_weights`, and `btauth/1` (no SDK inside the signer) |
| Policy & guard | `coldwall.policy` | Strict YAML policy loading, subnet/UID/share-cap checks, checkpoint payload binding, nonce replay & rate limiting |
| Signer daemon & proxy | `coldwall.vault`, `coldwall.proxy` | Out-of-process Unix-socket Ed25519 signer and `bittensor` v11 `Signer`-compatible client (`ColdwallWallet`) |
| Audit ledger | `coldwall.audit` | Append-only JSONL log with SHA-256 hash chaining and Ed25519 audit seals |
| Demo & web console | `coldwall.demo`, `coldwall.server`, `coldwall.static` | Reproducible offline attack replay, weight laboratory, and separate landing (`/`) + Security Console (`/console`) pages |

## SDK Compatibility Proof

Coldwall's minimal wire encoder is tested directly against `bittensor==11.3.16` (`RuntimeCodec`, `prepare_extrinsic`, `attach_signature`, and `http_auth.sign`/`verify`) using captured Bittensor Testnet runtime metadata (spec `601`, tx version `3`, block `8,712,632`).

```bash
pip install -e '.[dev,server,sdk-test]'
pytest -v
ruff check src tests
```

## Scope & Limits

- Coldwall enforces explicit operator rules (subnet, recipients, max weight share, freshness, replay, allowed operations). It does not judge whether an allowed weight vector is economically fair.
- The demo uses disposable Ed25519 hotkeys and an offline testnet checkpoint; nothing is broadcast to any network.
- Package metadata scanning (`--installed` or pin files) does not replace verifying artifact bytes and PyPI provenance.

## License

MIT
