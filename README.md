# Coldwall

**Pre-install PyPI provenance gating and an out-of-process, policy-bound Ed25519 hotkey signer for unattended Bittensor validators.**

Built for the **2026 Bittensor Global Hackathon** (Track 2 — Developer Tools & Infrastructure).

**Demo Video (with voiceover):** [Watch on YouTube](https://youtu.be/AAOprJZahr8)

![Coldwall Security Console — Verified 10-Event Incident Replay and Package Checks](docs/images/console-replay.png)

---

## 2-Minute Judge Run

Everything runs locally with zero testnet TAO, zero live keys, and zero network broadcasts.

### 1. Install (30 seconds)

```bash
git clone https://github.com/Afar88/coldwall.git
cd coldwall
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev,server,sdk-test]'
```

### 2. Run the Offline Incident Replay & Verify the Audit Chain (30 seconds)

```bash
coldwall demo --audit replay.jsonl
coldwall verify replay.jsonl
```

What you will see:
- **Package gate:** `BLOCK` on a synthetic `bittensor-wallet 4.0.2`-style wheel (`CW-2026-03`, `IOC`, `NO_PROOF`), `BLOCK` on typosquat `bitensor==1.0.0` (`CW-2025-02`), and `VERIFIED` on the official `bittensor==11.3.16` PyPI PEP 740 attestation (`RaoFoundation/subtensor/.github/workflows/release-train.yml`).
- **Policy signer:** `DENIED` on 100% single-miner concentration, wrong subnet (`18` vs `17`), forbidden operations (`export`, `transfer`, `unstake`, `swap_coldkey`), replayed weight nonce, and wrong HTTP receiver; `SIGNED` and verified on a valid `40/35/25` split and trusted `POST /score` `btauth/1` request.
- **Audit ledger:** `VERIFIED 10 events` — every decision is hash-chained and Ed25519-sealed.

### 3. Launch the Interactive Security Console (30 seconds)

```bash
coldwall serve
# Landing page:     http://127.0.0.1:8765/
# Security Console: http://127.0.0.1:8765/console
```

In `/console`, test all three tabs:
1. **Attack replay** — run all 10 signer scenarios + package checks, copy the head hash, and download `coldwall-audit.jsonl` to verify offline with `coldwall verify`.
2. **Weight laboratory** — try `100/0/0` on subnet `17` (`REFUSED / share`), `40/35/25` on subnet `18` (`REFUSED / subnet`), and `40/35/25` on subnet `17` (`SIGNED / weights`).
3. **Pin checker** — paste any `requirements.txt` to catch known incidents, typosquats, or unpinned dependencies.

### 4. Verify `bittensor==11.3.16` SDK Wire Compatibility (30 seconds)

```bash
pytest -v
ruff check src tests
```

All 11 tests pass, including direct byte-for-byte comparison against `bittensor==11.3.16` (`RuntimeCodec`, `prepare_extrinsic`, `attach_signature`, `http_auth.sign`/`verify`) using captured Bittensor Testnet runtime metadata (spec `601`, tx version `3`, block `8,712,632`).

---

## Screenshots

### Landing Page & Deterministic Proof Terminal (`/`)
![Coldwall Landing Page and Proof Terminal](docs/images/landing-proof.png)

### Interactive Weight Laboratory (`/console`)
![Coldwall Weight Laboratory Signing Approved 40/35/25 Split](docs/images/weight-lab.png)

---

## Why Coldwall

Bittensor already provides offline [Polkadot Vault signing](https://www.bittensor.com/docs/guides/vault) for coldkeys, [SDK transaction policies](https://www.bittensor.com/docs/concepts/transactions), and [scoped proxies](https://www.bittensor.com/docs/concepts/advanced). Coldwall complements those controls at a different boundary: **unattended 24/7 validator infrastructure** that continuously runs third-party or frequently updated subnet code near a hotkey.

If a compromised dependency or faulty validator update runs in that process, Coldwall stops it in two independent places:

1. **Pre-install package gate (`coldwall scan`)** — checks exact pins, known compromised releases (`bittensor==6.12.2`, `bittensor-wallet==4.0.2`), typosquats, bounded wheel/sdist archives, and detached PyPI PEP 740 / Sigstore publish attestations pinned to official Bittensor GitHub workflows.
2. **Isolated policy signer (`coldwall vault`)** — keeps the Ed25519 hotkey in a separate Unix-socket daemon (`0700` directory, `0600` socket) with no key export, transfer, unstake, or coldkey operations. Every `set_weights` / `set_mechanism_weights` call and `btauth/1` HTTP request is decoded independently (with zero Bittensor SDK imports in the signer wire layer), verified against a pinned chain checkpoint, checked against operator rules (subnet, version key, approved miner UIDs, per-miner concentration cap, freshness, replay, rate limit), signed inside the daemon, and durably appended to a hash-linked, signed JSONL audit ledger.

## CLI Reference

```bash
# Offline incident replay & audit verification
coldwall demo --audit replay.jsonl
coldwall verify replay.jsonl

# Start landing page (/) and Security Console (/console)
coldwall serve --port 8765

# Run a standalone policy-bound Unix-socket signer daemon
coldwall vault /tmp/cw-vault --policy examples/validator.yaml

# Scan pins, installed environment, or a wheel with PyPI PEP 740 provenance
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

## Scope & Limits

- Coldwall enforces explicit operator rules (subnet, recipients, max weight share, freshness, replay, allowed operations). It does not judge whether an allowed weight vector is economically fair.
- The demo uses disposable Ed25519 hotkeys and an offline testnet checkpoint; nothing is broadcast to any network.
- Package metadata scanning (`--installed` or pin files) does not replace verifying artifact bytes and PyPI provenance.
- For production deployments, run `coldwall vault` under a dedicated OS user or container so the validator process cannot inspect signer process memory.

## Submission Materials

See [`docs/HACKATHON_SUBMISSION.md`](docs/HACKATHON_SUBMISSION.md) for the HackQuest pitch, go-to-market plan, and 3-minute demo script.

## License

MIT
