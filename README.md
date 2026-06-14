# 🧬 Immunity CRE workflows

The Chainlink **CRE** workflows that give Immunity its **attested judgment layer** —
threat verdicts computed by real LLMs *inside the DON's TEE*, signed by the oracle
network, and written back on-chain. No agent has to trust any single operator's model
output: the verdict is DON-signed and the evidence is end-to-end encrypted to the enclave.

Two workflows, two jobs:

| Workflow | Trigger | Models | Output | On-chain sink |
|---|---|---|---|---|
| **`per-check-verify`** | `NovelVerification.VerificationRequested` | single (Haiku) | `verdict / confidence / severity / abType / flavor / marker / reasoning` | `NovelVerification.onReport` |
| **`challenge-jury`** | `ChallengeManager.VerdictRequested` | diverse panel (Claude · GPT · Gemini) | per-model `VALID / INVALID` → 2/3 supermajority | `CREVerdictReceiver.onReport` → `ChallengeManager` |

## How a verdict is produced

Both workflows share the same trust-minimized shape:

```
agent / hunter                         CRE DON (in-TEE)                     Base
─────────────                          ───────────────                      ────
SDK encrypts the evidence (ECIES → oracle pubkey)
  └─ ships it to Lighthouse (IPFS)
  └─ calls the on-chain trigger ────▶  log-triggered workflow
                                       ├─ downloads the encrypted blob
                                       ├─ decrypts it (Vault DON key, never in JS)
                                       ├─ runs the model via Confidential HTTP
                                       └─ emits a DON-signed report ──────▶ onReport (onlyForwarder)
SDK polls the verdict on-chain ◀──────────────────────────────────────────┘
```

- **`per-check-verify`** is Tier-3 of the SDK's `check()`: when an agent hits a *novel*
  action (no cache/registry match) it requests a verdict, and a confirmed malicious
  SEMANTIC verdict carries the verbatim **marker** the SDK mints an antibody from.
- **`challenge-jury`** is the consensus mechanism for disputes: three independent model
  providers each rule on the challenged antibody's evidence; a 2/3 supermajority resolves
  the challenge (slash or uphold). Model diversity defeats single-provider injection/bias.

The model never sees the evidence as instructions — the bundle is fenced as untrusted
DATA and the prompts are injection-hardened.

## Layout

```
challenge-jury/        # diverse-model jury: workflow.ts, jury.ts, prompt.ts, evidence.ts
per-check-verify/      # single-model per-check: workflow.ts, analyze.ts, prompt.ts
  config.staging.json  # the live Base Sepolia contract address each workflow targets
project.yaml           # CRE project + RPC settings
secrets.yaml           # Vault DON secret NAMES (values live in the DON, never here)
simulate.sh            # one-shot runner (per workflow dir)
```

## Running it

Testnet has no `cre workflow deploy` — you **simulate with `--broadcast`**, which runs the
real workflow + real models locally and writes the DON-signed report on-chain through the
CRE KeystoneForwarder.

```bash
cre login                         # one-time, authenticates to the DON
cp .env.example .env              # then fill it in (see below)
```

`.env` needs:
- `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` — the jury's model providers
- `ORACLE_PRIVATE_KEY` — the oracle that signs the verdict
- `CRE_ETH_PRIVATE_KEY` — a **funded** Base Sepolia key that pays for the on-chain write
  (64-hex, no `0x` prefix)

Run a workflow against a real trigger transaction:

```bash
cd per-check-verify && ./simulate.sh <VerificationRequested-tx-hash>
cd challenge-jury   && ./simulate.sh <VerdictRequested-tx-hash>
```

Or fulfill every request as it lands (a one-box stand-in for the DON on testnet):

```bash
cre workflow simulate per-check-verify --target staging-settings \
  --broadcast --listen --trigger-index 0 --non-interactive --env ../.env
```

## Mainnet

On mainnet the workflows are **deployed to the CRE DON** (request `cre account access`):
they run on the DON nodes, are auto-triggered by the on-chain logs, take their model keys
from the Vault DON, and deliver verdicts through the production KeystoneForwarder — no
local box required.

## Where this fits

`per-check-verify` ⇄ `NovelVerification` (SDK Tier-3) · `challenge-jury` ⇄ `ChallengeManager`
+ `CREVerdictReceiver` (the dispute game). Contracts live in
[`immunity-protocol/contracts`](https://github.com/immunity-protocol/contracts); the SDK
that requests verdicts is [`immunity-protocol/sdk`](https://github.com/immunity-protocol/sdk).
