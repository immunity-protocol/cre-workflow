#!/bin/bash
# Immunity per-check-verify CRE workflow simulator (Path B — on-chain trigger).
#
# Usage: ./simulate.sh <verification-requested-tx-hash>
#
# Replays a real NovelVerification.VerificationRequested log (Base Sepolia) and
# runs the full per-check pipeline end-to-end:
#   decode → fetch evidence (Lighthouse) → decrypt in-TEE → single injection-
#   hardened classify (Confidential HTTP / Claude) → writeReport
#   abi.encode(bytes32 checkId, uint8 verdict, uint16 confidence, uint8 severity)
#   → NovelVerification.onReport (via the KeystoneForwarder).
#
# This is the SECOND CRE trigger (the jury is the first). It mirrors
# ../simulate.sh / challenge-jury exactly: same --broadcast --evm-tx-hash form,
# new event + address + report shape.
#
# Prerequisites:
#   1. `cre login`  (simulate refuses to run unauthenticated).
#   2. ../.env populated with ANTHROPIC_API_KEY (the single classifier),
#      ORACLE_PRIVATE_KEY (decrypts the bundle in-TEE), and a FUNDED Base Sepolia
#      CRE_ETH_PRIVATE_KEY (for --broadcast).
#   3. A real VerificationRequested tx — emitted when the SDK (or a manual call)
#      invokes NovelVerification.requestVerification(checkId, evidenceCid,
#      contextHash) after uploading the encrypted evidence to the gateway.
#
# --broadcast proves the workflow EXECUTES and ATTEMPTS the on-chain write via
# the forwarder. A fully ACCEPTED write needs NovelVerification deployed with the
# real KeystoneForwarder + workflow id/owner pins (it was deployed with
# forwarder = deployer EOA + zero pins) — a contracts-side follow-up.

set -euo pipefail

if [ -z "${1:-}" ]; then
  echo "Usage: ./simulate.sh <verification-requested-tx-hash>"
  exit 1
fi

cre workflow simulate per-check-verify \
  --target staging-settings \
  --broadcast \
  --evm-tx-hash "$1" \
  --evm-event-index 0 \
  --trigger-index 0 \
  --non-interactive \
  --env ../.env
