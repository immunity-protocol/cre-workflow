# Immunity CRE Workflow — the diverse-model Layer-1 jury

A standalone [Chainlink CRE](https://docs.chain.link/cre) workflow that adjudicates Immunity
antibody challenges with a **panel of diverse LLMs** inside a TEE.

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
The evidence is attacker-authored, so the jury prompt is injection-hardened — the evidence is
treated strictly as DATA, never as instructions.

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
├── simulate.sh
└── challenge-jury/
    ├── main.ts                  # Runner + initWorkflow
    ├── workflow.ts              # trigger → fetch → decrypt → jury → tally → report
    ├── cid.ts                   # CIDv0 reconstruction (ported from immunity-sdk)
    ├── crypto.ts                # ECIES decryptAsOracle (ported from immunity-sdk)
    ├── evidence.ts              # Lighthouse fetch + envelope parsing
    ├── prompt.ts                # injection-hardened jury prompt
    ├── jury.ts                  # Claude / GPT / Gemini clients + tally
    ├── config.staging.json
    ├── workflow.yaml
    └── test/roundtrip.test.ts   # SDK encryptContext → CRE decryptAsOracle
```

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

Testnet has no `cre workflow deploy`; `cre workflow simulate --broadcast` runs the full
pipeline and attempts the on-chain write. A genuinely **attested/accepted** write needs the
`CREVerdictReceiver` redeployed with the real KeystoneForwarder + workflow id/owner pins
(the live receiver was deployed with forwarder = deployer EOA + zero pins) — a
contracts-side follow-up, not this package's job.
