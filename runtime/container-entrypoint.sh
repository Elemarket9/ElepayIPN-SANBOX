#!/usr/bin/env bash
# Container entrypoint: initialise once, optionally create demo institutions, then run the network.
#   SANDBOX_PUBLIC_HOST   DNS name or IP institutions use (certificate name); "auto" = this container's address
#   SANDBOX_DEMO=1        on first start, quick-start two demo institutions and give each test money
#   SANDBOX_SYNTHETIC=1   also run the demo institutions as simulated banks answering payments and lookups
set -euo pipefail
state=/var/lib/ipn/state; mkdir -p "$state"
port=${SANDBOX_DB_PORT:-5432}
for _ in $(seq 1 120); do pg_isready -q -h 127.0.0.1 -p "$port" && break; sleep 1; done
pg_isready -q -h 127.0.0.1 -p "$port" || { echo "database did not become ready" >&2; exit 1; }
# The database's certificate, read once over the shared loopback (this container shares the database's network
# namespace), then pinned: later connections use sslmode=verify-full against it.
export SANDBOX_DB_ROOTCERT=$state/db-root.pem
if [[ ! -s "$SANDBOX_DB_ROOTCERT" ]]; then
  rm -f "$SANDBOX_DB_ROOTCERT.tmp"
  for _ in $(seq 1 60); do
    openssl s_client -starttls postgres -connect "127.0.0.1:$port" </dev/null 2>/dev/null | openssl x509 > "$SANDBOX_DB_ROOTCERT.tmp" 2>/dev/null && break
    sleep 1
  done
  openssl x509 -in "$SANDBOX_DB_ROOTCERT.tmp" -noout >/dev/null 2>&1 || { echo "database does not offer TLS" >&2; exit 1; }
  mv "$SANDBOX_DB_ROOTCERT.tmp" "$SANDBOX_DB_ROOTCERT"
fi
host=${SANDBOX_PUBLIC_HOST:-auto}; [[ "$host" == auto ]] && host=$(hostname -I | awk '{print $1}')
if [[ -e "$state/.bootstrap-in-progress" ]]; then
  echo "Interrupted sandbox bootstrap; inspect database and state before recovery. Refusing to retry funding or serve partial state." >&2
  exit 1
fi
if [[ ! -e "$state/sandbox.env" ]]; then
  touch "$state/.bootstrap-in-progress"
  /opt/ipn/runtime/init.sh "$state" "$host"
  if [[ "${SANDBOX_DEMO:-0}" == 1 ]]; then
    /opt/ipn/runtime/quickstart.sh "$state" SBX-DEMO-BANK "Demo Sandbox Bank" BANK 18443
    /opt/ipn/runtime/quickstart.sh "$state" SBX-DEMO-WALLET "Demo Sandbox Wallet" MOBILE_MONEY 18444
    /opt/ipn/runtime/faucet.sh "$state" SBX-DEMO-BANK 10000000
    /opt/ipn/runtime/faucet.sh "$state" SBX-DEMO-WALLET 10000000
  fi
  rm -f "$state/.bootstrap-in-progress"
fi
# Existing volumes retain the certificate identity chosen during initialisation.
if [[ "${SANDBOX_PUBLIC_HOST:-auto}" != auto ]]; then
  saved_host=$( ( . "$state/sandbox.env"; printf '%s' "$SANDBOX_PUBLIC_HOST" ) )
  [[ "$saved_host" == "$host" ]] || { echo "Existing sandbox certificate host differs from configured host; refusing startup." >&2; exit 1; }
fi
exec /opt/ipn/runtime/start.sh "$state"
