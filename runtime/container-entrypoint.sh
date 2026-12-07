#!/usr/bin/env bash
# Container entrypoint: initialise once, optionally create demo institutions, then run the network.
#   SANDBOX_PUBLIC_HOST   DNS name or IP institutions use (certificate name); "auto" = this container's address
#   SANDBOX_DEMO=1        on first start, quick-start two demo institutions and give each test money
#   SANDBOX_SYNTHETIC=1   also run the demo institutions as simulated banks answering payments and lookups
set -euo pipefail
state=/var/lib/ipn/state
for _ in $(seq 1 120); do [[ -s /shared/db-root.pem ]] && pg_isready -q -h 127.0.0.1 -p "${SANDBOX_DB_PORT:-5432}" && break; sleep 1; done
export SANDBOX_DB_ROOTCERT=/shared/db-root.pem
host=${SANDBOX_PUBLIC_HOST:-auto}; [[ "$host" == auto ]] && host=$(hostname -I | awk '{print $1}')
if [[ ! -e "$state/sandbox.env" ]]; then
  /opt/ipn/runtime/init.sh "$state" "$host"
  if [[ "${SANDBOX_DEMO:-0}" == 1 ]]; then
    /opt/ipn/runtime/quickstart.sh "$state" SBX-DEMO-BANK "Demo Sandbox Bank" BANK 18443
    /opt/ipn/runtime/quickstart.sh "$state" SBX-DEMO-WALLET "Demo Sandbox Wallet" MOBILE_MONEY 18444
    /opt/ipn/runtime/faucet.sh "$state" SBX-DEMO-BANK 10000000
    /opt/ipn/runtime/faucet.sh "$state" SBX-DEMO-WALLET 10000000
  fi
fi
if [[ "${SANDBOX_SYNTHETIC:-0}" == 1 ]]; then
  . /opt/ipn/runtime/common.sh
  ( sleep 20; for b in "$state"/bundles/*; do
      sbx com.elepay.sandbox.client.SyntheticBank "$b" "${SANDBOX_SYNTHETIC_RATE:-0}" $(ls "$state/bundles" | grep -vx "$(basename "$b")") >> "$state/logs/synthetic-$(basename "$b").log" 2>&1 &
    done; wait ) &
fi
exec /opt/ipn/runtime/start.sh "$state"
