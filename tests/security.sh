#!/usr/bin/env bash
# Security evaluation pack, run end to end against a fresh sandbox (see docs/SECURITY-EVALUATION.md):
#   1. isolation attacks in both directions between two institutions;
#   2. revocation of a third institution: its gateway credentials and a live dashboard session are refused at once;
#   3. recovery drill: SIGKILL the whole network (and, if SANDBOX_DB_CRASH is set, the database) during a payment burst,
#      restart, and prove no acknowledged payment is lost, no hold is left and money is conserved;
#   4. backup and restore: pg_dump, restore into a new database, compare the books and run the witness on the copy.
# Needs what tests/network.sh needs. Optional: SANDBOX_DB_CRASH and SANDBOX_DB_RESTART, shell commands that crash and
# restart PostgreSQL (for example "pg_ctl -D DATA stop -m immediate" and "pg_ctl -D DATA start -w"), and
# SANDBOX_PG_TOOLS, a prefix that runs psql/pg_dump/pg_restore next to the server so their version matches it
# (for example "docker exec -i -e PGUSER -e PGPASSWORD CONTAINER").
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd); . "$root/runtime/common.sh"
state=${SANDBOX_TEST_STATE:-$(mktemp -d)}
bind=${SANDBOX_BIND_IP:-$(hostname -I | awk '{print $1}')}
net=
fail() { echo "FAIL: $*" >&2; tail -n 20 "$state"/logs/*.log >&2 2>/dev/null || true; exit 1; }
stop_hard() { [[ -n "$net" ]] && kill -9 -- "-$net" 2>/dev/null; wait "$net" 2>/dev/null || true; net=; }
trap 'if [[ -n "$net" ]]; then kill -- "-$net" 2>/dev/null; wait "$net" 2>/dev/null || true; fi' EXIT
start_network() {   # ports to wait for
  SANDBOX_BIND_IP=$bind setsid "$root/runtime/start.sh" "$state" >> "$state/start.out" 2>&1 &
  net=$!
  for _ in $(seq 1 180); do
    local up=1; for p in "$@"; do (exec 3<>"/dev/tcp/$bind/$p") 2>/dev/null || up=0; done
    if [[ $up == 1 ]]; then sleep 2; return 0; fi
    kill -0 "$net" 2>/dev/null || fail "network stopped: $(tail -5 "$state/start.out")"
    sleep 1
  done
  fail "network did not come up"
}
bundle() { echo "$state/bundles/$1"; }
pgtool() { ${SANDBOX_PG_TOOLS:-} "$@"; }
alarms() { grep -h "^WITNESS " "$state"/logs/witness*.log 2>/dev/null || true; }

"$root/runtime/init.sh" "$state" "$bind" >/dev/null || fail "init"
"$root/runtime/quickstart.sh" "$state" SBX-ALPHA-BANK "Alpha Sandbox Bank" BANK 18443 >/dev/null || fail "quickstart alpha"
"$root/runtime/quickstart.sh" "$state" SBX-BETA-WALLET "Beta Sandbox Wallet" MOBILE_MONEY 18444 >/dev/null || fail "quickstart beta"
"$root/runtime/quickstart.sh" "$state" SBX-GAMMA-BANK "Gamma Sandbox Bank" BANK 18445 >/dev/null || fail "quickstart gamma"
for b in SBX-ALPHA-BANK SBX-BETA-WALLET; do "$root/runtime/faucet.sh" "$state" $b 1000000 >/dev/null || fail "faucet $b"; done
"$root/runtime/faucet.sh" "$state" SBX-GAMMA-BANK 1000 >/dev/null || fail "faucet gamma"
start_network 18440 18443 18444 18445
echo "PASS: three institutions on production gateways"

# 1. Isolation, both directions.
sbx com.elepay.sandbox.client.IsolationAttacks "$(bundle SBX-ALPHA-BANK)" "$(bundle SBX-BETA-WALLET)" | tee "$state/isolation-ab.out" || fail "isolation alpha -> beta"
sbx com.elepay.sandbox.client.IsolationAttacks "$(bundle SBX-BETA-WALLET)" "$(bundle SBX-ALPHA-BANK)" | tee "$state/isolation-ba.out" || fail "isolation beta -> alpha"

# 2. Revocation: a live dashboard session and the institution's gateway credentials stop working at once.
. "$root/runtime/env.sh" "$state"
invite=$("$root/runtime/admin.sh" "$state" dashboard-invite SBX-GAMMA-BANK ops@gamma.example)
cookie=$(java -cp "$SANDBOX_CP" com.elepay.sandbox.dashboard.DashboardCheck --session "$invite" "$state/server/gateway-ca.pem" | tail -1)
"$root/runtime/admin.sh" "$state" revoke SBX-GAMMA-BANK "security evaluation drill" >/dev/null || fail "revoke"
java -cp "$SANDBOX_CP" com.elepay.sandbox.dashboard.DashboardCheck --expect-refused "$SANDBOX_DASHBOARD_URL" "$state/server/gateway-ca.pem" "$cookie" || fail "revoked dashboard session still works"
sbx com.elepay.sandbox.client.IsolationAttacks --revoked "$(bundle SBX-GAMMA-BANK)" || fail "revoked institution still served"

# 3. Recovery drill. Alpha and Beta were each funded 1,000,000 GHS and scheme fees are 0, so together they must always
# hold exactly 2,000,000 GHS whatever moved between them.
acks=$state/drill-acks.txt; : > "$acks"
# Its own process group, so the drill kills the Java client itself and not just the shell that started it.
setsid bash -c '. "$1/runtime/common.sh"; shift; sbx "$@"' _ "$root" com.elepay.sandbox.client.RecoveryCheck load \
  "$(bundle SBX-ALPHA-BANK)" "$(bundle SBX-BETA-WALLET)" 2000 "$acks" > "$state/drill-load.out" 2>&1 &
load=$!
for _ in $(seq 1 240); do [[ $(wc -l < "$acks") -ge 60 ]] && break; sleep 0.5; done
[[ $(wc -l < "$acks") -ge 60 ]] || fail "payment burst did not start: $(cat "$state/drill-load.out")"
stop_hard; kill -9 -- "-$load" 2>/dev/null || true; wait "$load" 2>/dev/null || true
crashed_db=no
if [[ -n "${SANDBOX_DB_CRASH:-}" ]]; then bash -c "$SANDBOX_DB_CRASH" >/dev/null; bash -c "$SANDBOX_DB_RESTART" >/dev/null; crashed_db=yes; fi
echo "DRILL: killed every network process (SIGKILL) after $(wc -l < "$acks") acknowledged payments; database crashed too: $crashed_db"
t0=$(date +%s%N)
start_network 18440 18443 18444
t1=$(date +%s%N)
grep -q "skipping revoked institution SBX-GAMMA-BANK" "$state/start.out" || fail "revoked institution not skipped on restart"
echo "PASS: network back in $(( (t1 - t0) / 1000000 )) ms, without the revoked institution"
diagnose() {
  pgtool psql -h 127.0.0.1 -p "$SANDBOX_DB_PORT" -d "$SANDBOX_DB_NAME" -X -c "SELECT state, sender, receiver, count(*), sum(amount), min(created_at), max(created_at) FROM transfers WHERE state NOT IN ('SETTLED_FINAL','REJECTED') GROUP BY 1,2,3" \
    -c "SELECT participant, available, reserved FROM positions" \
    -c "SELECT e.recipient, e.kind, count(*) FROM participant_event e JOIN transfers t ON t.id=e.transfer WHERE t.state NOT IN ('SETTLED_FINAL','REJECTED') GROUP BY 1,2" \
    -c "SELECT recipient, max(sequence) FROM participant_event GROUP BY 1" -c "SELECT * FROM participant_event_cursor" \
    -c "SELECT * FROM governance_controls" \
    -c "WITH t AS (SELECT id FROM transfers WHERE state='PENDING_INQUIRY' ORDER BY created_at LIMIT 1)
        SELECT t.id, (SELECT count(*) FROM native_payment_delivery('SBX-BETA-WALLET', t.id)) AS deliverable,
               (SELECT string_agg(r.status||'/'||coalesce(r.error_code,'-'),',') FROM iso_processing_results r WHERE r.uetr=t.id) AS results,
               (SELECT string_agg(m.operation||'/'||m.status,',') FROM iso_message_receipts m WHERE m.uetr=t.id) AS receipts FROM t" >&2 || true
  echo "--- load" >&2; cat "$state/drill-load.out" >&2; echo "--- acks $(wc -l < "$acks")" >&2
}
sbx com.elepay.sandbox.client.RecoveryCheck verify "$(bundle SBX-ALPHA-BANK)" "$(bundle SBX-BETA-WALLET)" "$acks" 2000000 300 || { diagnose; fail "recovery"; }
sleep 5
[[ -z "$(alarms)" ]] || fail "witness alarm after recovery: $(alarms)"
echo "PASS: witness explains every balance after the crash"

# 4. Backup and restore.
pgc=(-h 127.0.0.1 -p "$SANDBOX_DB_PORT")
pgtool pg_dump "${pgc[@]}" -d "$SANDBOX_DB_NAME" -Fc > "$state/backup.dump" || fail "pg_dump"
restore=${SANDBOX_DB_NAME}_restore
pgtool psql "${pgc[@]}" -d postgres -X -q -c "DROP DATABASE IF EXISTS $restore" -c "CREATE DATABASE $restore" || fail "create restore database"
pgtool pg_restore "${pgc[@]}" -d "$restore" --exit-on-error < "$state/backup.dump" || fail "pg_restore"
books="SELECT (SELECT count(*) FROM journal)||'|'||(SELECT count(*) FROM transfers)||'|'||(SELECT sum(opening) FROM positions)||'|'||(SELECT md5(string_agg(t::text, ',' ORDER BY t::text)) FROM chain_head t)"
live=$(pgtool psql "${pgc[@]}" -d "$SANDBOX_DB_NAME" -Atc "$books"); copy=$(pgtool psql "${pgc[@]}" -d "$restore" -Atc "$books")
[[ "$live" == "$copy" ]] || fail "restored books differ: $live vs $copy"
url=${SANDBOX_DB_URL/\/$SANDBOX_DB_NAME\?/\/$restore\?}
( exec env IPN_ENV=production IPN_NETWORK_ID=elepay-ipn-sandbox-v1 IPN_HEALTH_BIND=127.0.0.1 IPN_HEALTH_PORT=9199 \
    IPN_WITNESS_DB_URL="$url" IPN_WITNESS_DB_USER=sbx_witness IPN_WITNESS_DB_PASSWORD_FILE="$state/secrets/witness.pw" \
    IPN_WITNESS_ANCHOR_KEY_ID="$SANDBOX_ANCHOR_KEY_ID" IPN_WITNESS_ANCHOR_PQ="$SANDBOX_ANCHOR_PQ" IPN_WITNESS_ANCHOR_EC="$SANDBOX_ANCHOR_EC" \
    IPN_WITNESS_LOG="$state/witness-restore.state" java -cp "$SANDBOX_CP" com.elepay.ipn.app.Ipn witness ) > "$state/logs/witness-restore.log" 2>&1 &
w=$!
sleep 15
kill -0 "$w" 2>/dev/null || fail "witness on the restored copy stopped: $(tail -5 "$state/logs/witness-restore.log")"
kill "$w"; wait "$w" 2>/dev/null || true
[[ -z "$(alarms)" ]] || fail "witness alarm on the restored copy: $(alarms)"
echo "PASS: backup restored into a new database with identical books ($live), and the witness explains every balance on the copy"
