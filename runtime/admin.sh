#!/usr/bin/env bash
# Operator commands with the state's environment: runtime/admin.sh STATE_DIR invite|register|revoke|list ...
set -euo pipefail
. "$(dirname "$0")/env.sh" "${1:?state}"; shift
sbx com.elepay.sandbox.admin.SandboxAdmin "$@"
