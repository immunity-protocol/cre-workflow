#!/bin/bash
# Immunity challenge-jury CRE workflow simulator.
#
# Usage: ./simulate.sh <verdict-requested-tx-hash>
#
# Replays a real ChallengeManager.VerdictRequested log (Base Sepolia) and runs
# the full pipeline end-to-end:
#   decode → fetch evidence (Lighthouse) → decrypt in-TEE → 3-model jury →
#   tally → writeReport to CREVerdictReceiver.
#
# Prerequisites:
#   1. `cre login`  (simulate refuses to run unauthenticated).
#   2. challenge-jury/../.env populated with ANTHROPIC_API_KEY, OPENAI_API_KEY,
#      GEMINI_API_KEY (real 3-model panel), ORACLE_PRIVATE_KEY (the v1 oracle
#      key), and a FUNDED Base Sepolia CRE_ETH_PRIVATE_KEY (for --broadcast).
#   3. A real VerdictRequested tx — emitted once an antibody is published and a
#      challenge is opened on the live contracts.
#
# --broadcast proves the workflow EXECUTES and ATTEMPTS the on-chain write via
# the mock forwarder. A fully ACCEPTED write needs the CREVerdictReceiver
# redeployed with the real KeystoneForwarder + workflow id/owner pins (B-2).

set -euo pipefail

if [ -z "${1:-}" ]; then
  echo "Usage: ./simulate.sh <verdict-requested-tx-hash>"
  exit 1
fi

cre workflow simulate challenge-jury \
  --target staging-settings \
  --broadcast \
  --evm-tx-hash "$1" \
  --evm-event-index 0 \
  --trigger-index 0 \
  --non-interactive \
  --env .env
