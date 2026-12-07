#!/usr/bin/env bash
# End-to-end sandbox network test: init, quick-start two institutions, faucet, start every production service,
# then the smoke check (name enquiry, a settled payment with verified proofs, a rejected payment).
# Needs an empty PostgreSQL on 127.0.0.1:$SANDBOX_DB_PORT serving TLS with SANDBOX_DB_ROOTCERT, and PGUSER/PGPASSWORD
# for its superuser. Uses a temporary state directory unless SANDBOX_TEST_STATE is set.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd); . "$root/runtime/common.sh"
state=${SANDBOX_TEST_STATE:-$(mktemp -d)}
bind=${SANDBOX_BIND_IP:-$(hostname -I | awk '{print $1}')}
fail() { echo "FAIL: $*" >&2; tail -n 30 "$state"/logs/*.log >&2 2>/dev/null || true; exit 1; }
"$root/runtime/init.sh" "$state" "$bind" || fail "init"
"$root/runtime/quickstart.sh" "$state" SBX-ALPHA-BANK "Alpha Sandbox Bank" BANK 18443 >/dev/null || fail "quickstart alpha"
"$root/runtime/quickstart.sh" "$state" SBX-BETA-WALLET "Beta Sandbox Wallet" MOBILE_MONEY 18444 >/dev/null || fail "quickstart beta"
"$root/runtime/faucet.sh" "$state" SBX-ALPHA-BANK 1000000 >/dev/null || fail "faucet"
"$root/runtime/faucet.sh" "$state" SBX-BETA-WALLET 1000000 >/dev/null || fail "faucet"
if "$root/runtime/faucet.sh" "$state" SBX-ALPHA-BANK 49000001 >/dev/null 2>&1; then fail "faucet allowance exceeded"; fi
echo "PASS: initialised, two institutions quick-started, faucet funded 1,000,000 GHS each and refused going past the allowance"

SANDBOX_BIND_IP=$bind "$root/runtime/start.sh" "$state" > "$state/start.out" 2>&1 &
network=$!
trap 'kill $network 2>/dev/null; wait $network 2>/dev/null || true' EXIT
for _ in $(seq 1 120); do
  if (exec 3<>"/dev/tcp/$bind/18443") 2>/dev/null && (exec 3<>"/dev/tcp/$bind/18444") 2>/dev/null; then break; fi
  kill -0 $network 2>/dev/null || fail "network stopped: $(cat "$state/start.out")"
  sleep 1
done
sleep 2
echo "PASS: production gateways listening on $bind:18443 and $bind:18444"
sbx com.elepay.sandbox.client.NetworkCheck "$state/bundles/SBX-ALPHA-BANK" "$state/bundles/SBX-BETA-WALLET" \
  sandbox-authority-1 "$state/authority/authority-pq.spki" "$state/authority/authority-ec.spki" | tee "$state/network-check.out" || fail "network check"
grep -q "PASS: payment to an unknown account" "$state/network-check.out" || fail "network check"
uetr=$(grep -o "UETR [0-9a-f-]*" "$state/network-check.out" | head -1 | cut -d' ' -f2)
invite_a=$("$root/runtime/admin.sh" "$state" dashboard-invite SBX-ALPHA-BANK treasury@alpha.example)
invite_b=$("$root/runtime/admin.sh" "$state" dashboard-invite SBX-BETA-WALLET ops@beta.example)
java -cp "$SANDBOX_CP" com.elepay.sandbox.dashboard.DashboardCheck "$invite_a" "$invite_b" "$state/server/gateway-ca.pem" "$uetr" || fail "dashboard check"
grep -q "UNBACKED\|MISMATCH\|BROKEN_CHAIN\|INVALID_FUNDING" "$state/logs/witness.log" && fail "witness raised an alarm"
echo "PASS: witness explains every balance"
