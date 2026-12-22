# Coldwall — 2026 Bittensor Global Hackathon Submission

**Track:** Track 2 — Developer Tools & Infrastructure  
**Repository:** https://github.com/Afar88/coldwall  
**Demo Video:** https://youtu.be/AAOprJZahr8  
**License:** MIT

---

## 1. One-Liner

Pre-install PyPI provenance gating and an out-of-process, policy-bound Ed25519 hotkey signer for unattended Bittensor validators.

## 2. Problem

Bittensor already provides offline Polkadot Vault signing for coldkeys, SDK transaction policies, and scoped proxies, and the core team remediated past PyPI incidents (`bittensor==6.12.2`, `bittensor-wallet==4.0.2`).

However, **unattended 24/7 validator infrastructure** still has a practical operational boundary gap: validators continuously execute third-party or frequently updated subnet code in the same Python process that holds or invokes hotkey signing for `set_weights` and `btauth/1` traffic. If a backdoored dependency or faulty validator update lands in that environment, the validator process can immediately sign abusive weights (for example, directing 100% of emissions to a single miner or targeting the wrong subnet) before an operator notices.

## 3. Solution

Coldwall adds two independent, minimal-trust boundaries around validator operations:

1. **Pre-Install Package Gate (`coldwall scan`)**
   - Enforces exact version pins, catches known compromised Bittensor releases (`CW-2024-01`, `CW-2026-03`) and lookalike typosquats (`CW-2025-02`).
   - Performs bounded inspection of wheels/sdists (path traversal, symlink escapes, metadata mismatches, suspicious native/source indicators).
   - Verifies detached PyPI PEP 740 / Sigstore publish attestations pinned to official `RaoFoundation/subtensor` GitHub release workflows.

2. **Isolated Policy Signer (`coldwall vault`) & SDK-Compatible Proxy (`ColdwallWallet`)**
   - Holds the Ed25519 hotkey inside a separate Unix-socket daemon (`0700` directory, `0600` socket) with **zero Bittensor SDK imports** in the signer wire layer.
   - Exposes no key export, `transfer`, `unstake`, or `swap_coldkey` operations.
   - Independently decodes `set_weights`, `set_mechanism_weights`, and `btauth/1` HTTP payloads, binds extrinsics to a pinned chain checkpoint, and enforces operator policy: subnet ID, version key, approved miner UIDs, maximum per-miner share cap (basis points), freshness, nonce replay protection, receiver/route allowlist, and signing rate limits.
   - Writes every decision to a hash-linked, Ed25519-signed JSONL audit ledger verifiable offline (`coldwall verify`).

3. **Verified Wire Compatibility**
   - Tested directly against `bittensor==11.3.16` (`RuntimeCodec`, `prepare_extrinsic`, `attach_signature`, and `http_auth.sign`/`verify`) using captured Bittensor Testnet runtime metadata (spec `601`, tx version `3`, block `8,712,632`).

## 4. Go-To-Market & Adoption Path

- **Target Users:** Professional Bittensor validator operators, staking-as-a-service teams, and subnet founders running automated CI/CD for validator nodes.
- **Zero-Friction Drop-In:**
  - Add `coldwall scan requirements.txt` to CI/Docker builds in 1 line.
  - Run `coldwall vault` as a separate systemd service/OS user and swap the validator's signer object to `ColdwallWallet` without rewriting subnet scoring logic.
- **Open-Source Distribution:** MIT-licensed Python package (`pip install coldwall`), zero testnet TAO or external SaaS lock-in required, with a clear roadmap for hardware-backed signer backends (YubiHSM/KMS) and multi-subnet policy templates.

---

## 5. 3-Minute Demo Video Script

### 0:00–0:30 — The Problem (Landing Page `/`)
- Open `http://127.0.0.1:8765/`.
- Show the hero headline (*"Untrusted validator code should never reach the key"*) and the signing-boundary diagram.
- Explain clearly: Bittensor already has Vault for coldkeys and fixed past PyPI incidents; Coldwall protects the **unattended validator hotkey** when subnet code or dependencies change.

### 0:30–1:15 — Pre-Install Gate + Live Incident Replay (`/console` → Attack Replay)
- Click **Run the incident replay**.
- Point to the left sidebar showing the strict operator policy: Subnet `17`, Allowed UIDs `7, 19, 42`, Max per-miner share `40%`, Checkpoint `8,712,632`.
- Show the 3 package checks:
  - Synthetic `bittensor-wallet 4.0.2`-style wheel → **BLOCK** (`CW-2026-03`, `IOC`, `NO_PROOF`).
  - Typosquat `bitensor==1.0.0` → **BLOCK** (`CW-2025-02`).
  - Official `bittensor==11.3.16` wheel attestation → **PASS** (`RaoFoundation/subtensor/.github/workflows/release-train.yml`).
- Show the 10-event signer ledger: 8 denials (100% single-miner vote, wrong subnet 18, `export`/`transfer`/`unstake`/`swap_coldkey`, replayed nonce, unauthorized HTTP receiver) and 2 verified signatures (`40/35/25` weights + trusted `POST /score`).

### 1:15–1:55 — Interactive Weight Laboratory & Pin Checker
- Switch to **Weight laboratory**:
  1. Submit `100/0/0` on Subnet `17` → **REFUSED / share** (exceeds 40% cap).
  2. Submit `40/35/25` on Subnet `18` → **REFUSED / subnet**.
  3. Submit `40/35/25` on Subnet `17` → **SIGNED / weights** (real Ed25519 signature returned and verified).
- Switch to **Pin checker**:
  1. Check default pins → **BLOCK** with advisory findings.
  2. Check `bittensor==11.3.16` → **PASS**.

### 1:55–2:30 — Tamper-Evident Audit Verification & CLI Proof
- Click **Retain head hash** and **Download audit** (`coldwall-audit.jsonl`).
- Switch to terminal and run:
  ```bash
  coldwall verify ~/Downloads/coldwall-audit.jsonl --head <COPIED_HEAD_HASH>
  coldwall demo --audit replay.jsonl && coldwall verify replay.jsonl
  ```
- Show `VERIFIED 10 events` — proving every allow/deny decision is cryptographically chained and signed.

### 2:30–3:00 — SDK Compatibility & Wrap-Up
- Run `pytest -v` in the terminal to show all 11 tests passing, including `test_wire_matches_bittensor_v11_sdk_for_both_weight_calls_and_http` against `bittensor==11.3.16`.
- Close with the GitHub URL (`https://github.com/Afar88/coldwall`) and MIT open-source pitch.
