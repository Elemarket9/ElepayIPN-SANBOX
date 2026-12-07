#!/usr/bin/env bash
# Sandbox shortcut: onboard an institution and write its ready-to-use bundle to STATE/bundles/PARTICIPANT.
#   runtime/quickstart.sh STATE_DIR SBX-NAME "Legal Name" TYPE PORT        (TYPE: BANK, MOBILE_MONEY, ...)
# Restart the network (runtime/start.sh) to bring the institution's gateway up.
set -euo pipefail
. "$(dirname "$0")/env.sh" "${1:?state}"
participant=${2:?participant}; name=${3:?legal name}; type=${4:?type}; port=${5:?gateway port}
sbx com.elepay.sandbox.admin.SandboxAdmin quickstart "$participant" "$name" "$type" "https://$SANDBOX_PUBLIC_HOST:$port" "$state/bundles/$participant"
