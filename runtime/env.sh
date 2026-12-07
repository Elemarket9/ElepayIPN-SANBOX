# Sourced by the per-state runtime scripts: loads STATE/sandbox.env and the operator environment for the admin tools.
# Usage inside a script: . runtime/env.sh STATE_DIR
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); . "$here/common.sh"
state=$(cd "${1:?state directory}" && pwd)
set -a; . "$state/sandbox.env"; set +a
export SANDBOX_OWNER_DB_PASSWORD_FILE=$state/secrets/owner.pw
export SANDBOX_EMERGENCY_DB_USER=sbx_emergency SANDBOX_EMERGENCY_DB_PASSWORD_FILE=$state/secrets/emergency.pw
export SANDBOX_CLIENT_CA=$state/ca/ca.pem SANDBOX_CA_DIR=$state/ca CA_PASS_FILE=$state/secrets/ca.pass
export SANDBOX_AUTHORITY_DIR=$state/authority SANDBOX_AUTHORITY_KEY_ID=sandbox-authority-1
export SANDBOX_ANCHOR_KEY_ID=sandbox-authority-1 SANDBOX_ANCHOR_PQ=$state/authority/authority-pq.spki SANDBOX_ANCHOR_EC=$state/authority/authority-ec.spki
export SANDBOX_AGENT_DIR=$state/agent SANDBOX_AGENT_KEY_ID=agent-1 SANDBOX_AGENT_ATTESTATION=$state/agent/attestation
export SANDBOX_GATEWAY_CA=$state/server/gateway-ca.pem SANDBOX_SIGNER_ROOT=$state/signer
