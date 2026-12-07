#!/usr/bin/env bash
# Disposable end-to-end onboarding test: CA, institution kit, invitation, registration, refusals, revocation.
# Needs a fresh sandbox database (migrations, network identity, cap and onboarding schema installed) and:
#   SANDBOX_PSQL         command prefix running psql as the owner, e.g. "docker exec -i C psql -X -v ON_ERROR_STOP=1 -U ipn_owner -d db"
#   SANDBOX_DB_URL       JDBC URL of the same database (loopback)
#   SANDBOX_OWNER_DB_USER, SANDBOX_OWNER_DB_PASSWORD     owner login for the admin tool
#   ADMIN_CP             classpath of sandbox-admin
set -euo pipefail
cd "$(dirname "$0")/.."
: "${SANDBOX_PSQL:?}" "${SANDBOX_DB_URL:?}" "${SANDBOX_OWNER_DB_USER:?}" "${SANDBOX_OWNER_DB_PASSWORD:?}" "${ADMIN_CP:?}"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT; umask 077
sql() { $SANDBOX_PSQL -Atc "$1"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
secret() { printf '%s' "$2" > "$work/$1"; chmod 600 "$work/$1"; echo "$work/$1"; }

sql "CREATE ROLE sbx_emergency LOGIN IN ROLE ipn_emergency PASSWORD 'disposable-ci-emergency'" >/dev/null
export IPN_ENV=production IPN_NETWORK_ID=elepay-ipn-sandbox-v1
export SANDBOX_OWNER_DB_PASSWORD_FILE=$(secret owner.pw "$SANDBOX_OWNER_DB_PASSWORD")
export SANDBOX_EMERGENCY_DB_USER=sbx_emergency SANDBOX_EMERGENCY_DB_PASSWORD_FILE=$(secret emergency.pw disposable-ci-emergency)
export CA_PASS_FILE=$(secret ca.pass disposable-ca-password) STOREPASS_FILE=$(secret store.pass disposable-store-password)
export SANDBOX_AUTHORITY_DIR=$work/authority SANDBOX_AUTHORITY_KEY_ID=sandbox-authority-1 SANDBOX_CLIENT_CA=$work/ca/ca.pem
admin() { java -cp "$ADMIN_CP" com.elepay.sandbox.admin.SandboxAdmin "$@"; }

# Operator: CA, test-only scheme authority, the gateway's response keys (normally the signer's public keys).
ops/client-ca.sh init "$work/ca" >/dev/null
java kit/ParticipantKeygen.java "$work/authority" authority >/dev/null
java kit/ParticipantKeygen.java "$work/response" response >/dev/null
# Institution: its own TLS key and message keys; only the CSR and .spki files leave its machine.
kit/client-certificate-request.sh SBX-ACME-BANK "$work/acme" >/dev/null 2>&1
java kit/ParticipantKeygen.java "$work/acme" >/dev/null
ops/client-ca.sh sign "$work/ca" "$work/acme/client.csr" "$work/acme/client.pem" SBX-ACME-BANK >/dev/null 2>&1

token=$(admin invite SBX-ACME-BANK "Acme Sandbox Bank" BANK ops@acme.example 7)
[[ "$token" == sbxinv_* ]] || fail "no invitation token"
[[ "$(sql "SELECT count(*) FROM sandbox.invitations WHERE token_sha256=sha256(convert_to('$token','UTF8'))")" == 1 ]] || fail "token hash not stored"
[[ "$(sql "SELECT count(*) FROM sandbox.invitations WHERE position('$token' in legal_name||contact_email)>0")" == 0 ]] || fail "token stored in clear"
admin register "$token" "$work/acme/client.pem" "$work/acme/message-pq.spki" "$work/acme/message-ec.spki" acme-1 "$work/response" "$work/out" >/dev/null
[[ "$(stat -c %a "$work/out/SBX-ACME-BANK.gateway-password")" == 600 ]] || fail "gateway password file not owner-only"
for check in \
  "SELECT count(*) FROM participants WHERE id='SBX-ACME-BANK' AND display_name='Acme Sandbox Bank' AND status='ACTIVE'" \
  "SELECT count(*) FROM participant_certificates WHERE participant='SBX-ACME-BANK' AND revoked_at IS NULL" \
  "SELECT count(*) FROM participant_signing_keys WHERE participant='SBX-ACME-BANK' AND key_id='acme-1'" \
  "SELECT count(*) FROM participant_key_attestations WHERE participant='SBX-ACME-BANK' AND key_id='acme-1'" \
  "SELECT count(*) FROM gateway_response_keys WHERE participant='SBX-ACME-BANK' AND revoked_at IS NULL" \
  "SELECT count(*) FROM gateway_principals WHERE participant='SBX-ACME-BANK' AND disabled_at IS NULL" \
  "SELECT count(*) FROM sandbox.institutions WHERE participant='SBX-ACME-BANK' AND access_revoked_at IS NULL"; do
  [[ "$(sql "$check")" == 1 ]] || fail "after registration: $check"
done
[[ "$(sql "SET SESSION AUTHORIZATION sbx_gw_sbx_acme_bank; SELECT gateway_bound_actor()" | tail -1)" == SBX-ACME-BANK ]] || fail "gateway login not bound to the institution"
[[ "$(sql "SELECT count(*) FROM positions WHERE participant='SBX-ACME-BANK'")" == 0 ]] || fail "onboarding must not create liquidity"
echo "PASS: invited institution registered with its own keys, a CA-issued certificate, an attested key and a bound gateway login"

# Refusals: a used token, a certificate the sandbox CA did not issue (refused before the database is touched), an unknown token.
if admin register "$token" "$work/acme/client.pem" "$work/acme/message-pq.spki" "$work/acme/message-ec.spki" acme-2 "$work/response" "$work/out" >/dev/null 2>&1; then fail "token reused"; fi
token2=$(admin invite SBX-ROGUE-BANK "Rogue Sandbox Bank" BANK ops@rogue.example 1)
keytool -genkeypair -keystore "$work/rogue.p12" -storetype PKCS12 -storepass disposable-store-password -alias r -keyalg EC -groupname secp256r1 -dname CN=SBX-ROGUE-BANK -validity 2 >/dev/null 2>&1
keytool -exportcert -rfc -keystore "$work/rogue.p12" -storepass disposable-store-password -alias r -file "$work/rogue.pem" >/dev/null 2>&1
java kit/ParticipantKeygen.java "$work/rogue" >/dev/null
if admin register "$token2" "$work/rogue.pem" "$work/rogue/message-pq.spki" "$work/rogue/message-ec.spki" rogue-1 "$work/response" "$work/out" >/dev/null 2>&1; then fail "self-signed certificate accepted"; fi
[[ "$(sql "SELECT count(*) FROM participants WHERE id='SBX-ROGUE-BANK'")" == 0 ]] || fail "refused registration left a participant"
[[ "$(sql "SELECT count(*) FROM sandbox.invitations WHERE participant='SBX-ROGUE-BANK' AND used_at IS NULL")" == 1 ]] || fail "refused registration consumed the invitation"
if admin register sbxinv_not-a-real-token "$work/acme/client.pem" "$work/acme/message-pq.spki" "$work/acme/message-ec.spki" x-1 "$work/response" "$work/out" >/dev/null 2>&1; then fail "unknown token accepted"; fi
admin revoke-invite SBX-ROGUE-BANK "withdrawn after failed registration" >/dev/null
if sql "UPDATE sandbox.invitations SET revoked_at=NULL WHERE participant='SBX-ROGUE-BANK'" >/dev/null 2>&1; then fail "revoked invitation reopened"; fi
if sql "DELETE FROM sandbox.access_events" >/dev/null 2>&1; then fail "audit trail deleted"; fi
echo "PASS: reused, unknown and wrongly certified registrations refused without side effects; invitations and audit are tamper-resistant"

# Revocation through the engine's emergency functions.
admin revoke SBX-ACME-BANK "sandbox access ended" >/dev/null
for check in \
  "SELECT count(*) FROM participant_certificates WHERE participant='SBX-ACME-BANK' AND revoked_at IS NOT NULL" \
  "SELECT count(*) FROM gateway_principals WHERE participant='SBX-ACME-BANK' AND disabled_at IS NOT NULL" \
  "SELECT count(*) FROM gateway_response_keys WHERE participant='SBX-ACME-BANK' AND revoked_at IS NOT NULL" \
  "SELECT count(*) FROM pg_roles WHERE rolname='sbx_gw_sbx_acme_bank' AND NOT rolcanlogin" \
  "SELECT count(*) FROM sandbox.institutions WHERE participant='SBX-ACME-BANK' AND access_revoked_at IS NOT NULL"; do
  [[ "$(sql "$check")" == 1 ]] || fail "after revocation: $check"
done
[[ "$(sql "SELECT string_agg(action,',' ORDER BY sequence) FROM sandbox.access_events")" == "INVITE,REGISTER,REGISTER_REFUSED,INVITE,REGISTER_REFUSED,INVITE_REVOKED,ACCESS_REVOKED" ]] \
  || fail "audit trail: $(sql "SELECT string_agg(action,',' ORDER BY sequence) FROM sandbox.access_events")"
echo "PASS: revocation disables the gateway, revokes certificate and response keys, closes the login and is audited"
