#!/bin/bash
# Immunity per-check-verify CRE workflow simulator.
#
# Usage: ./simulate.sh [malicious|benign]
#
# Builds an HTTP-trigger payload (the action bundle ECIES-encrypted to the oracle
# pubkey derived from ORACLE_PRIVATE_KEY) and runs the full per-check pipeline:
#   http-trigger → decrypt in-TEE → injection-hardened classify (Confidential
#   HTTP / Claude) → sign verdict (runtime.report) → return attested verdict.
#
# This is the per-check Tier-3 leg of the ENShell firewall model: the SDK pays
# the mandatory check fee (funds compute) and invokes THIS workflow per novel
# (cache-miss) action; the attested verdict rides the HTTP response back to the
# SDK, which carries it into publish().attestation. No on-chain write, no new
# contract — the jury-shaped CREVerdictReceiver does not fit a novel-action
# verdict, so the attestation is delivered off-chain (mechanism path A).
#
# Prerequisites:
#   1. `cre login`.
#   2. ../.env populated with ANTHROPIC_API_KEY (the classifier) and
#      ORACLE_PRIVATE_KEY (decrypts the bundle in-TEE; its compressed pubkey is
#      the SDK preset's creOraclePublicKey).

set -euo pipefail

KIND="${1:-malicious}"
PAYLOAD="$(mktemp -t per-check-payload.XXXXXX.json)"

set -a
# shellcheck disable=SC1091
source ../.env
set +a

bun run ../tools/make-per-check-payload.ts "$KIND" > "$PAYLOAD"

cre workflow simulate per-check-verify \
  --target staging-settings \
  --http-payload "$PAYLOAD" \
  --trigger-index 0 \
  --non-interactive \
  --env ../.env
