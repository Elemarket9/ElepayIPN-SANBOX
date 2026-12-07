#!/usr/bin/env bash
# Self-service test money: runtime/faucet.sh STATE_DIR SBX-NAME AMOUNT   (net allowance per institution:
# SANDBOX_FAUCET_ALLOWANCE, default 50,000,000 GHS; the network-wide GH₵5bn ceiling always applies)
set -euo pipefail
. "$(dirname "$0")/env.sh" "${1:?state}"
sbx com.elepay.sandbox.admin.FundingGate faucet "${2:?participant}" "${3:?amount}"
