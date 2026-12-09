#!/usr/bin/env bash
# SANDBOX ONLY. Starts the whole network from an initialised state directory, in production mode:
#   finality signer + its sandbox signer, independent authority, witness, and for every onboarded institution its
#   own sandbox signer, production gateway (mutual TLS on SANDBOX_BIND_IP:PORT) and production clearing worker.
#   runtime/start.sh STATE_DIR          (runs in the foreground; any process exiting stops the network)
# SANDBOX_BIND_IP: the literal interface address gateways listen on (default: the host's first address).
set -euo pipefail
. "$(dirname "$0")/env.sh" "${1:?state}"
bind=${SANDBOX_BIND_IP:-$(hostname -I | awk '{print $1}')}
run=$state/run logs=$state/logs; mkdir -p "$run" "$logs"
# After a crash, sockets from the previous run are left behind; without this a signer would look ready before it is.
rm -f "$run"/*.sock
pin=$state/secrets/signer.pin
pids=()
stop() {
  if (( ${#pids[@]} )); then
    kill "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
  fi
}
trap stop EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
launch() {   # name, then env assignments and the command
  local name=$1; shift
  # Every service starts at once; on a small VM the first database connections can take longer than the engine's
  # 5-second defaults. The pool's wait is also the driver's login timeout, so both are raised (engine maximums 60 s).
  ( exec env IPN_ENV=production IPN_NETWORK_ID=elepay-ipn-sandbox-v1 IPN_HEALTH_BIND=127.0.0.1 \
      IPN_DB_CONNECT_TIMEOUT_SECONDS="${SANDBOX_DB_CONNECT_TIMEOUT_SECONDS:-30}" \
      IPN_DB_POOL_CONNECTION_TIMEOUT_MS="${SANDBOX_DB_POOL_CONNECTION_TIMEOUT_MS:-30000}" "$@" ) >"$logs/$name.log" 2>&1 &
  pids+=($!)
}
signer() {   # name, key dir, aliases...
  local name=$1 dir=$2; shift 2
  launch "signer-$name" java -cp "$SANDBOX_SIGNER_JAR" com.elepay.sandbox.signer.SignerDaemon "$dir" "$run/$name.sock" "$pin" "$@"
  printf 'security.provider.13=com.elepay.sandbox.signer.SandboxSignerProvider %s\n' "$run/$name.sock" > "$run/$name.security"
  local pid=${pids[-1]}
  for ((attempt=0; attempt<${SANDBOX_SIGNER_READY_ATTEMPTS:-300}; attempt++)); do
    kill -0 "$pid" 2>/dev/null || break
    [[ -S "$run/$name.sock" ]] && return 0
    sleep 0.1
  done
  echo "signer $name did not start; see $logs/signer-$name.log" >&2; return 1
}
db() { echo "${1}_URL=$SANDBOX_DB_URL" "${1}_USER=$2" "${1}_PASSWORD_FILE=$3"; }   # engine prefix, login, password file
ipn() { local security=$1; shift; echo java ${security:+-Djava.security.properties=$security} -cp "$SANDBOX_CP" com.elepay.ipn.app.Ipn "$@"; }

signer finality "$state/signer/_finality" finality-pq:ML-DSA-65 finality-ec:EC
launch finality $(db IPN_FINALITY_DB sbx_finality "$state/secrets/finality.pw") IPN_FINALITY_KEY_ID=sandbox-finality-1 \
  IPN_FINALITY_BACKEND=provider IPN_FINALITY_PROVIDER=ElepaySandboxSigner IPN_FINALITY_KEYSTORE_TYPE=SandboxSigner \
  IPN_FINALITY_PIN_FILE="$pin" IPN_FINALITY_PQ_ALIAS=finality-pq IPN_FINALITY_EC_ALIAS=finality-ec \
  $(ipn "$run/finality.security" finality-production)
launch authority $(db IPN_AUTHORITY_DB sbx_authority "$state/secrets/authority.pw") IPN_AUTHORITY_ANCHOR_KEY_ID="$SANDBOX_ANCHOR_KEY_ID" \
  IPN_AUTHORITY_ANCHOR_PQ="$SANDBOX_ANCHOR_PQ" IPN_AUTHORITY_ANCHOR_EC="$SANDBOX_ANCHOR_EC" $(ipn "" authority-production)
launch witness $(db IPN_WITNESS_DB sbx_witness "$state/secrets/witness.pw") IPN_WITNESS_ANCHOR_KEY_ID="$SANDBOX_ANCHOR_KEY_ID" \
  IPN_WITNESS_ANCHOR_PQ="$SANDBOX_ANCHOR_PQ" IPN_WITNESS_ANCHOR_EC="$SANDBOX_ANCHOR_EC" IPN_WITNESS_LOG="$state/witness/witness.log" $(ipn "" witness)

launch dashboard DASHBOARD_BIND="$bind:${SANDBOX_DASHBOARD_PORT:-18440}" DASHBOARD_KEYSTORE="$state/server/server.p12" \
  DASHBOARD_KEYSTORE_PASSWORD_FILE="$state/secrets/store.pass" DASHBOARD_DB_URL="$SANDBOX_DB_URL" DASHBOARD_DB_USER=sbx_dashboard \
  DASHBOARD_DB_PASSWORD_FILE="$state/secrets/dashboard.pw" java -cp "$SANDBOX_CP" com.elepay.sandbox.dashboard.Dashboard

# Revoked institutions keep their files but get no gateway or worker: their login is closed, and one process failing
# to connect would otherwise stop the whole network on the next restart.
revoked=$(sbx com.elepay.sandbox.admin.SandboxAdmin revoked)
index=0
declare -A demo_ports=()
for portfile in "$state"/signer/*/gateway.port; do
  [[ -e "$portfile" ]] || continue
  dir=$(dirname "$portfile"); bank=$(basename "$dir"); lower=$(tr 'A-Z-' 'a-z_' <<<"$bank"); port=$(cat "$portfile")
  if grep -qx -- "$bank" <<<"$revoked"; then echo "skipping revoked institution $bank"; continue; fi
  signer "$bank" "$dir" response-pq:ML-DSA-65 response-ec:EC
  launch "gateway-$bank" $(db IPN_GATEWAY_DB "sbx_gw_$lower" "$dir/$bank.gateway-password") IPN_GATEWAY_BIND="$bind:$port" \
    IPN_TLS_KEYSTORE="$state/server/server.p12" IPN_TLS_TRUSTSTORE="$state/server/client-trust.p12" \
    IPN_TLS_KEY_PASSWORD_FILE="$state/secrets/store.pass" IPN_TLS_TRUST_PASSWORD_FILE="$state/secrets/store.pass" \
    IPN_RESPONSE_BACKEND=provider IPN_RESPONSE_PROVIDER=ElepaySandboxSigner IPN_RESPONSE_KEYSTORE_TYPE=SandboxSigner \
    IPN_RESPONSE_PIN_FILE="$pin" IPN_RESPONSE_PQ_ALIAS=response-pq IPN_RESPONSE_EC_ALIAS=response-ec IPN_RESPONSE_KEY_ID="ipn-response-${bank,,}" \
    $(ipn "$run/$bank.security" gateway-production "$bank")
  launch "clearing-$bank" $(db IPN_DB ipn_app "$state/secrets/app.pw") IPN_HEALTH_PORT=$((9100 + index)) \
    $(ipn "" clearing-production "$bank")
  if [[ "$bank" == SBX-DEMO-BANK || "$bank" == SBX-DEMO-WALLET ]]; then
    demo_ports[$bank]=$port
  fi
  index=$((index + 1))
done
# Simulate only explicitly created demo identities, never a partner's onboarding bundle.
# Wait for listeners instead of guessing a fixed delay. Simulators join the same supervision group.
if [[ "${SANDBOX_SYNTHETIC:-0}" == 1 ]]; then
  synthetic_opts=()
  if [[ -n "${SANDBOX_PUBLIC_HOST:-}" && ! "$SANDBOX_PUBLIC_HOST" =~ ^[0-9.]+$ && "$SANDBOX_PUBLIC_HOST" != *:* ]]; then
    printf '%s %s\n' "$bind" "$SANDBOX_PUBLIC_HOST" > "$run/synthetic.hosts"
    synthetic_opts+=("-Djdk.net.hosts.file=$run/synthetic.hosts")
  fi
  for bank in SBX-DEMO-BANK SBX-DEMO-WALLET; do
    port=${demo_ports[$bank]:-}
    [[ -n "$port" ]] || continue
    bundle=$state/bundles/$bank
    [[ -f "$bundle/institution.properties" ]] || { echo "Missing demo bundle: $bank" >&2; exit 1; }
    ready=0
    for ((attempt=0; attempt<${SANDBOX_GATEWAY_READY_SECONDS:-180}; attempt++)); do
      for pid in "${pids[@]}"; do
        kill -0 "$pid" 2>/dev/null || { echo "Sandbox process exited during startup" >&2; exit 1; }
      done
      if (exec 3<>"/dev/tcp/$bind/$port") 2>/dev/null; then ready=1; break; fi
      sleep 1
    done
    [[ "$ready" == 1 ]] || { echo "Gateway $bank did not become ready" >&2; exit 1; }
    peers=()
    for peer in SBX-DEMO-BANK SBX-DEMO-WALLET; do
      if [[ "$peer" != "$bank" && -n "${demo_ports[$peer]:-}" ]]; then peers+=("$peer"); fi
    done
    launch "synthetic-$bank" java "${synthetic_opts[@]}" -cp "$SANDBOX_CP" com.elepay.sandbox.client.SyntheticBank "$bundle" "${SANDBOX_SYNTHETIC_RATE:-0}" "${peers[@]}"
  done
fi
echo "ELEPAY IPN sandbox running: ${#pids[@]} processes, $index institution gateway(s) on $bind; logs in $logs"
if wait -n "${pids[@]}"; then status=0; else status=$?; fi
echo "a sandbox process exited (status $status); stopping the network (see $logs)" >&2
exit 1
