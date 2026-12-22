#!/usr/bin/env bash
# Keeper job: extends the TTL of the contract instance and every indexed
# persistent entry in the remittance hub and the payment escrow by calling their
# admin-only bump_all entrypoints. Contracts without an ID set are skipped, but
# at least one ID is required. One failed contract does not stop the other from
# being bumped; the script still exits non-zero.
set -euo pipefail
: "${KEEPER_SECRET_KEY:?KEEPER_SECRET_KEY must be set}"
: "${ADMIN_ADDRESS:?ADMIN_ADDRESS must be set (the contract admin; bump_all requires its auth)}"

if [[ -z "${REMITTANCE_HUB_CONTRACT_ID:-}" && -z "${PAYMENT_ESCROW_CONTRACT_ID:-}" ]]; then
  echo "Set REMITTANCE_HUB_CONTRACT_ID and/or PAYMENT_ESCROW_CONTRACT_ID" >&2
  exit 1
fi

failed=0
bump() { # name contract_id
  if [[ -z "$2" ]]; then
    echo "WARNING: no contract ID for $1, skipping it" >&2
    return
  fi
  echo "Extending storage TTLs of $1 ($2)"
  if ! stellar contract invoke \
    --id "$2" \
    --source-account "$KEEPER_SECRET_KEY" \
    --network "${STELLAR_NETWORK:-testnet}" \
    -- bump_all --admin "$ADMIN_ADDRESS"; then
    echo "ERROR: bump_all failed for $1" >&2
    failed=1
  fi
}

bump "remittance hub" "${REMITTANCE_HUB_CONTRACT_ID:-}"
bump "payment escrow" "${PAYMENT_ESCROW_CONTRACT_ID:-}"
exit "$failed"
