#!/usr/bin/env bash
# Disposable end-to-end funding test: signed synthetic liquidity through the verifying gate, under the GH₵5bn ceiling.
# Same environment as tests/onboarding.sh; run after it on the same database.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${SANDBOX_PSQL:?}" "${SANDBOX_DB_URL:?}" "${SANDBOX_OWNER_DB_USER:?}" "${SANDBOX_OWNER_DB_PASSWORD:?}" "${ADMIN_CP:?}"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT; umask 077
sql() { $SANDBOX_PSQL -Atc "$1"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
secret() { printf '%s' "$2" > "$work/$1"; chmod 600 "$work/$1"; echo "$work/$1"; }
export IPN_ENV=production IPN_NETWORK_ID=elepay-ipn-sandbox-v1
export SANDBOX_OWNER_DB_PASSWORD_FILE=$(secret owner.pw "$SANDBOX_OWNER_DB_PASSWORD")
export CA_PASS_FILE=$(secret ca.pass disposable-ca-password) STOREPASS_FILE=$(secret store.pass disposable-store-password)
export SANDBOX_AUTHORITY_DIR=$work/authority SANDBOX_AUTHORITY_KEY_ID=sandbox-authority-1 SANDBOX_CLIENT_CA=$work/ca/ca.pem
export SANDBOX_ANCHOR_KEY_ID=sandbox-authority-1 SANDBOX_ANCHOR_PQ=$work/authority/authority-pq.spki SANDBOX_ANCHOR_EC=$work/authority/authority-ec.spki
run() { java -cp "$ADMIN_CP" "com.elepay.sandbox.admin.$@"; }

ops/client-ca.sh init "$work/ca" >/dev/null
java kit/ParticipantKeygen.java "$work/authority" authority >/dev/null
for bank in SBX-FUND-A SBX-FUND-B; do
  d="$work/$bank"; java kit/ParticipantKeygen.java "$d/response" response >/dev/null   # each gateway signs with its own key
  kit/client-certificate-request.sh "$bank" "$d" >/dev/null 2>&1; java kit/ParticipantKeygen.java "$d" >/dev/null
  ops/client-ca.sh sign "$work/ca" "$d/client.csr" "$d/client.pem" "$bank" >/dev/null 2>&1
  token=$(run SandboxAdmin invite "$bank" "Synthetic ${bank#SBX-}" BANK ops@example.org 1)
  run SandboxAdmin register "$token" "$d/client.pem" "$d/message-pq.spki" "$d/message-ec.spki" k1 "$d/response" "$work/out" >/dev/null
done

# The settlement agent, attested by the scheme authority; a rogue agent attested by a self-made authority.
run SettlementAgent keygen "$work/agent" >/dev/null
run SettlementAgent attest "$work/authority" sandbox-authority-1 "$work/agent" agent-1 30 > "$work/agent.att"
java kit/ParticipantKeygen.java "$work/rogue-authority" authority >/dev/null
run SettlementAgent keygen "$work/rogue" >/dev/null
run SettlementAgent attest "$work/rogue-authority" sandbox-authority-1 "$work/rogue" agent-1 30 > "$work/rogue.att"
fund() { run SettlementAgent fund "$work/agent" agent-1 "$work/agent.att" "$1" "$2" "$3" > "$work/line"; run FundingGate apply "$work/line"; }
budget() { sql "SELECT net_issued FROM sandbox_liquidity_budget"; }
before=$(budget)

fund SBX-FUND-A FUND 3000000000.00 >/dev/null
fund SBX-FUND-B FUND 1000000000.00 >/dev/null
[[ "$(sql "SELECT sum(available) FROM position_stripes WHERE participant='SBX-FUND-A'")" == 3000000000.0000 ]] || fail "A not funded"
remaining=$(sql "SELECT 5000000000-net_issued FROM sandbox_liquidity_budget")
if fund SBX-FUND-B FUND "$(sql "SELECT ($remaining+0.01)::numeric(20,2)")" >/dev/null 2>&1; then fail "ceiling exceeded"; fi
fund SBX-FUND-B FUND "$remaining" >/dev/null
[[ "$(budget)" == 5000000000.0000 ]] || fail "ceiling not reached exactly: $(budget)"
if fund SBX-FUND-A FUND 0.01 >/dev/null 2>&1; then fail "funded past GH₵5bn"; fi
echo "PASS: signed funding through the verifying gate fills exactly to GH₵5,000,000,000.00 and not one pesewa more"

run SettlementAgent fund "$work/rogue" agent-1 "$work/rogue.att" SBX-FUND-A FUND 1.00 > "$work/forged"
count=$(sql "SELECT count(*) FROM funding_instructions")
if run FundingGate apply "$work/forged" >/dev/null 2>&1; then fail "forged agent accepted"; fi
fund SBX-FUND-A DEFUND 1.00 >/dev/null
cp "$work/line" "$work/replay"
if run FundingGate apply "$work/replay" >/dev/null 2>&1; then fail "instruction replayed"; fi
[[ "$(sql "SELECT count(*) FROM funding_instructions")" == $((count+1)) ]] || fail "refused instructions reached the database"

run SettlementAgent fund "$work/agent" agent-1 "$work/agent.att" SBX-ROGUE FUND 1.00 > "$work/unknown"
if run FundingGate apply "$work/unknown" >/dev/null 2>&1; then fail "funding for a non-institution accepted"; fi
echo "PASS: forged agent, replayed instruction and non-institution funding refused; nothing extra reached the database"

# Settlement statement for the witness: the account holds what was signed in.
held=$(budget)
run SettlementAgent statement "$work/agent" agent-1 "$work/agent.att" IPN-SANDBOX-SETTLEMENT "$held" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$work/stmt"
run FundingGate record-statement "$work/stmt" >/dev/null
[[ "$(sql "SELECT count(*) FROM settlement_account_statements WHERE balance=$held")" == 1 ]] || fail "statement not recorded"
run SettlementAgent statement "$work/rogue" agent-1 "$work/rogue.att" IPN-SANDBOX-SETTLEMENT "$held" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$work/fake-stmt"
if run FundingGate record-statement "$work/fake-stmt" >/dev/null 2>&1; then fail "forged statement recorded"; fi
[[ "$(sql "SELECT count(*) FROM sandbox.access_events WHERE action='FUNDING'")" == 4 ]] || fail "funding audit"
echo "PASS: settlement statements verified before recording; every applied instruction audited"
