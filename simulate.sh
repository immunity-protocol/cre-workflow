#!/bin/bash
# Immunity challenge-jury CRE workflow simulator.
# Usage: ./simulate.sh <verdict-requested-tx-hash> [--broadcast]
#
# Replays a ChallengeManager.VerdictRequested log and runs the full pipeline:
#   decode → fetch evidence (Lighthouse) → decrypt in-TEE → 3-model jury →
#   tally → the report it would write to CREVerdictReceiver.

set -euo pipefail

if [ -z "${1:-}" ]; then
  echo "Usage: ./simulate.sh <verdict-requested-tx-hash> [--broadcast]"
  exit 1
fi

TX="$1"
shift || true

cre workflow simulate challenge-jury \
  --target staging-settings \
  --evm-tx-hash "$TX" \
  --evm-event-index 0 \
  --trigger-index 0 \
  --non-interactive \
  --env .env \
  "$@"
