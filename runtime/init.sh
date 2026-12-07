#!/usr/bin/env bash
# SANDBOX ONLY. One-time initialisation of a hosted sandbox: database, service logins, test-only keys and certificates.
#   runtime/init.sh STATE_DIR PUBLIC_HOST
# PUBLIC_HOST is the DNS name (or IP) institutions use to reach the gateways; it goes into the gateway certificate.
# Database: a fresh PostgreSQL reachable on 127.0.0.1 (SANDBOX_DB_PORT, default 5432) where psql connects as the
# owning superuser (PGUSER / PGPASSWORD), serving TLS with a certificate for 127.0.0.1 whose public PEM is
# SANDBOX_DB_ROOTCERT: the engine's production services require sslmode=verify-full even on loopback.
# Everything secret is written owner-only under STATE_DIR.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); . "$here/common.sh"
state=${1:?state directory}; public_host=${2:?public host name or IP}
: "${SANDBOX_DB_ROOTCERT:?SANDBOX_DB_ROOTCERT must name the database server certificate (PEM)}"
[[ -e "$state/sandbox.env" ]] && { echo "already initialised: $state" >&2; exit 1; }
umask 077; mkdir -p "$state"/{secrets,authority,agent,ca,server,signer,witness,bundles,logs}
state=$(cd "$state" && pwd)
port=${SANDBOX_DB_PORT:-5432} db=${SANDBOX_DB_NAME:-elepay_ipn_sandbox}
psql_owner() { psql -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$port" -d "$db" "$@"; }
rand() { head -c 48 /dev/urandom | base64 -w0 | tr -dc 'A-Za-z0-9' | head -c 32; }
secret() { rand > "$state/secrets/$1"; chmod 600 "$state/secrets/$1"; cat "$state/secrets/$1"; }
hexof() { od -An -v -tx1 "$1" | tr -d ' \n'; }

echo "== database"
psql -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$port" -d postgres -tc "SELECT 1 FROM pg_database WHERE datname='$db'" | grep -q 1 \
  || psql -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$port" -d postgres -c "CREATE DATABASE $db"
app_pw=$(secret app.pw)
psql_owner -c "CREATE ROLE ipn_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '$app_pw'; CREATE ROLE ipn_maker NOLOGIN; CREATE ROLE ipn_checker NOLOGIN; CREATE ROLE ipn_emergency NOLOGIN"
for m in "$SANDBOX_MIGRATIONS"/V*.sql; do psql_owner --single-transaction -f "$m" >/dev/null; done
psql_owner -c "INSERT INTO public.ipn_network_identity(network_id) VALUES ('elepay-ipn-sandbox-v1')"
# The clearing runtime's read and lock grants (the engine's bootstrap step, without its fixture participants).
# Money still moves only through the SECURITY DEFINER functions; these are read-only plus two lock helpers.
psql_owner -c "GRANT USAGE ON SCHEMA public TO ipn_app;
  GRANT EXECUTE ON FUNCTION lock_ipn_participants(text,text), lock_participant_event_cursors(text[]) TO ipn_app;
  GRANT SELECT ON participants,positions,position_stripes,transfers,journal,chain_head,journal_heads,participant_event,participant_event_cursor TO ipn_app"
# Sandbox default: a name enquiry before each credit is available but optional. SANDBOX_REQUIRE_NAME_CONFIRMATION=1
# keeps the production rule (every credit must follow a confirmed name enquiry for that exact account).
psql_owner -c "UPDATE public.ipn_settings SET value=${SANDBOX_REQUIRE_NAME_CONFIRMATION:-0} WHERE key='name_confirmation_required'"
for f in install-sandbox-cap install-sandbox-onboarding install-sandbox-funding install-sandbox-dashboard; do psql_owner -f "$SANDBOX_SQL/$f.sql" >/dev/null; done
for role in authority:ipn_authority:8 finality:ipn_finality:4 witness:ipn_witness:4 emergency:ipn_emergency:4 dashboard:sandbox_dashboard:16; do
  IFS=: read -r name group limit <<<"$role"; pw=$(secret "$name.pw")
  psql_owner -c "CREATE ROLE sbx_$name LOGIN IN ROLE $group NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT $limit PASSWORD '$pw'"
done
owner_pw=${PGPASSWORD:-}; printf '%s' "$owner_pw" > "$state/secrets/owner.pw"; chmod 600 "$state/secrets/owner.pw"

echo "== test-only scheme authority, settlement agent, certificate authorities"
sbx com.elepay.sandbox.admin.SettlementAgent keygen "$state/agent" >/dev/null
java "$SANDBOX_KIT/ParticipantKeygen.java" "$state/authority" authority >/dev/null
sbx com.elepay.sandbox.admin.SettlementAgent attest \
  "$state/authority" sandbox-authority-1 "$state/agent" agent-1 365 > "$state/agent/attestation"
secret ca.pass >/dev/null; secret store.pass >/dev/null
CA_PASS_FILE="$state/secrets/ca.pass" "$SANDBOX_OPS/client-ca.sh" init "$state/ca" >/dev/null 2>&1
store=$(cat "$state/secrets/store.pass")
san="DNS:$public_host"; [[ "$public_host" =~ ^[0-9.]+$ ]] && san="IP:$public_host"
keytool -genkeypair -keystore "$state/server/server-ca.p12" -storetype PKCS12 -storepass "$store" -alias server-ca -keyalg EC -groupname secp256r1 \
  -dname "CN=ELEPAY IPN Sandbox Gateway CA (TEST ONLY)" -validity 1825 -ext bc:c=ca:true,pathlen:0 -ext ku:c=keyCertSign,cRLSign >/dev/null 2>&1
keytool -exportcert -rfc -keystore "$state/server/server-ca.p12" -storepass "$store" -alias server-ca -file "$state/server/gateway-ca.pem" >/dev/null 2>&1
keytool -genkeypair -keystore "$state/server/server.p12" -storetype PKCS12 -storepass "$store" -alias server -keyalg EC -groupname secp256r1 \
  -dname "CN=$public_host" -validity 365 >/dev/null 2>&1
keytool -certreq -keystore "$state/server/server.p12" -storepass "$store" -alias server -file "$state/server/server.csr" >/dev/null 2>&1
keytool -gencert -rfc -keystore "$state/server/server-ca.p12" -storepass "$store" -alias server-ca -infile "$state/server/server.csr" -outfile "$state/server/server.pem" \
  -validity 365 -ext "SAN=$san" -ext eku=serverAuth -ext ku:c=digitalSignature >/dev/null 2>&1
keytool -importcert -noprompt -keystore "$state/server/server.p12" -storepass "$store" -alias server-ca -file "$state/server/gateway-ca.pem" >/dev/null 2>&1
keytool -importcert -keystore "$state/server/server.p12" -storepass "$store" -alias server -file "$state/server/server.pem" >/dev/null 2>&1
keytool -importcert -noprompt -keystore "$state/server/client-trust.p12" -storetype PKCS12 -storepass "$store" -alias client-ca -file "$state/ca/ca.pem" >/dev/null 2>&1

echo "== finality signer keys"
sbx com.elepay.sandbox.admin.SettlementAgent keygen "$state/signer/_finality" >/dev/null   # agent-*.pk8 layout
for k in pq ec; do mv "$state/signer/_finality/agent-$k.pk8" "$state/signer/_finality/finality-$k.pk8"; mv "$state/signer/_finality/agent-$k.spki" "$state/signer/_finality/finality-$k.spki"; done
psql_owner -c "INSERT INTO public.core_finality_keys(key_id,login,ml_dsa,ecdsa,valid_from,valid_until) VALUES('sandbox-finality-1','sbx_finality',
  decode('$(hexof "$state/signer/_finality/finality-pq.spki")','hex'),decode('$(hexof "$state/signer/_finality/finality-ec.spki")','hex'),now()-interval '1 minute',now()+interval '89 days')"
secret signer.pin >/dev/null

{
  echo "# Generated by runtime/init.sh. Paths only; secrets live in files next to it."
  for kv in "SANDBOX_STATE=$state" "SANDBOX_PUBLIC_HOST=$public_host" \
            "SANDBOX_DB_URL=jdbc:postgresql://127.0.0.1:$port/$db?sslmode=verify-full&sslrootcert=$SANDBOX_DB_ROOTCERT" \
            "SANDBOX_OWNER_DB_USER=${PGUSER:-postgres}" "SANDBOX_DB_PORT=$port" "SANDBOX_DB_NAME=$db" \
            "SANDBOX_DASHBOARD_URL=https://$public_host:${SANDBOX_DASHBOARD_PORT:-18440}"; do
    printf '%s=%q\n' "${kv%%=*}" "${kv#*=}"
  done
} > "$state/sandbox.env"
echo "Initialised $state. Add institutions with runtime/quickstart.sh, then start the network with runtime/start.sh."
