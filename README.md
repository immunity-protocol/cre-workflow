# Immunity CRE Workflows — Layer-1 jury + per-check Tier-3 verify

Two standalone [Chainlink CRE](https://docs.chain.link/cre) workflows, each log-triggered on a
Base Sepolia event, each evaluating attacker-authored evidence with injection-hardened LLM
classification inside a TEE and writing a DON-signed report back on-chain.

**1. `challenge-jury` — the diverse-model Layer-1 jury** (adjudicates antibody challenges):

```
ChallengeManager.VerdictRequested(antibodyId, evidenceCid)   ← Base Sepolia log trigger
  → reconstruct the CIDv0 + fetch the antibody evidence from Lighthouse
  → decrypt the sensitive context in-TEE with the Vault DON oracle key (ECIES)
  → 3 diverse-model evaluations (Claude / GPT / Gemini) via Confidential HTTP
  → tally valid / invalid votes
  → writeReport abi.encode(bytes32 antibodyId, uint16 invalidVotes, uint16 validVotes)
       → CREVerdictReceiver (0xA3FD7E9E7dDc32A25441b93F34AaEcEbE0304485)
```

Model diversity is the security defense: one model's injection or bias can't swing the panel.

**2. `per-check-verify` — per-check Tier-3 novel-action verify** (Path B, on-chain trigger):

```
NovelVerification.VerificationRequested(checkId, requester, evidenceCid, contextHash)
       ← Base Sepolia log trigger (0xeD6e42578D5168d12D310d8f89A51f50942006c9)
  → reconstruct the CIDv0s + fetch the public envelope + encrypted bundle from Lighthouse
  → decrypt the action bundle in-TEE with the Vault DON oracle key (ECIES)
  → SINGLE injection-hardened classify (Claude) via Confidential HTTP
  → writeReport abi.encode(bytes32 checkId, uint8 verdict, uint16 confidence, uint8 severity)
       → NovelVerification.onReport (via the KeystoneForwarder)
```

Per-check is single-model (the jury is the diverse panel — kept separate). The verdict enum is
the contract's `BENIGN=0, SUSPICIOUS=1, MALICIOUS=2` (this differs from the SDK publish-side
enum — a benign action returns verdict=0). The SDK pays the mandatory `check()` fee, which funds
the compute, so every novel (cache-miss) action runs attested through the TEE.

The evidence is attacker-authored in both, so the prompts are injection-hardened — the evidence
is treated strictly as DATA, never as instructions.

## Why standalone (not an SDK import)

The CRE runtime is a restricted pure-JS sandbox (WASM/QuickJS): `@chainlink/cre-sdk` + `noble`
+ `viem` + `zod` only — no `node:crypto`, no `ethers`, no Node built-ins. The Immunity SDK uses
both, so it cannot be imported. The two pieces shared across the SDK↔CRE boundary are copied
**verbatim**, not imported, and proven byte-compatible by a round-trip test:

- `crypto.ts` — `decryptAsOracle` (the exact inverse of the SDK's `encryptContext`).
- `cid.ts` — `hex32ToCid` (the same CIDv0 reconstruction the gateway + SDK use).

## Layout

```
immunity-cre-workflow/
├── project.yaml                 # Base Sepolia RPC
├── secrets.yaml                 # Vault DON secret names
├── .env.example
├── simulate.sh                  # jury simulator
├── challenge-jury/
│   ├── workflow.ts              # trigger → fetch → decrypt → jury → tally → report
│   ├── cid.ts / crypto.ts / evidence.ts / prompt.ts / jury.ts
│   ├── config.staging.json / workflow.yaml
│   └── test/roundtrip.test.ts   # SDK encryptContext → CRE decryptAsOracle
└── per-check-verify/
    ├── main.ts                  # Runner + initWorkflow
    ├── workflow.ts              # log-trigger → fetch → decrypt → classify → writeReport
    ├── cid.ts                   # CIDv0 reconstruction (ported from immunity-sdk)
    ├── crypto.ts                # ECIES decryptAsOracle (verbatim, byte-compatible)
    ├── evidence.ts              # Lighthouse fetch (evidenceCid + contextHash, both off the event)
    ├── prompt.ts                # injection-hardened per-check classify prompt
    ├── analyze.ts               # single-model Claude classify, fail-closed to SUSPICIOUS
    ├── config.staging.json      # NovelVerification address + Lighthouse gateway
    ├── workflow.yaml
    └── simulate.sh              # per-check simulator
```

The driver that emits a real `VerificationRequested` (uploads evidence → calls
`requestVerification`) lives in the contracts repo: `immunity-contracts/scripts/request-verification.ts`.

## Run

```bash
cd challenge-jury && bun install
bun test                  # round-trip byte-compat proof (SDK encrypt → CRE decrypt)
bunx tsc --noEmit         # type check

cre workflow build challenge-jury --target staging-settings   # compile to WASM (green)
```

Full pipeline (testnet = simulation). First `cre login`, then populate `.env` (see
`.env.example` — the three model keys, `ORACLE_PRIVATE_KEY`, and a funded
`CRE_ETH_PRIVATE_KEY`), then run against a **real** `VerdictRequested` tx:

```bash
./simulate.sh <VerdictRequested-tx-hash>
# expands to:
cre workflow simulate challenge-jury --target staging-settings \
  --broadcast --evm-tx-hash <tx> --evm-event-index 0 --trigger-index 0 \
  --non-interactive --env .env
```

### per-check-verify (Path B, on-chain trigger)

The per-check workflow log-triggers on a **real** `NovelVerification.VerificationRequested` tx.
Emit one with the contracts-repo driver (uploads the encrypted evidence to the gateway, then
calls `requestVerification`), then replay it through the simulator:

```bash
# 1) emit the trigger (contracts repo; deployer signer, mints + pays the 0.002 USDC checkFee)
cd immunity-contracts
ORACLE_PUBKEY=<compressed-oracle-pubkey> KIND=malicious \
  npx hardhat run scripts/request-verification.ts --network baseSepolia
#  → prints: VerificationRequested tx: 0x<hash>

# 2) run the per-check pipeline against that tx
cd ../immunity-cre-workflow/per-check-verify
./simulate.sh 0x<hash>
# expands to:
cre workflow simulate per-check-verify --target staging-settings \
  --broadcast --evm-tx-hash 0x<hash> --evm-event-index 0 --trigger-index 0 \
  --non-interactive --env ../.env
```

Testnet has no `cre workflow deploy`; `cre workflow simulate --broadcast` runs the full pipeline
and attempts the on-chain write. A genuinely **attested/accepted** write needs the sink (
`CREVerdictReceiver` for the jury, `NovelVerification` for per-check) deployed with the real
KeystoneForwarder + workflow id/owner pins (both live contracts use forwarder = deployer EOA +
zero pins) — a contracts-side follow-up, not this package's job.
