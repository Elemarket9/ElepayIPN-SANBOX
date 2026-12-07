#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
expected=$(cat ENGINE_COMMIT)
[[ "$expected" =~ ^[0-9a-f]{40}$ ]]
[[ "$(git -C engine rev-parse HEAD)" == "$expected" ]]
git -C engine diff --quiet HEAD --
[[ -z "$(git -C engine status --porcelain --untracked-files=all)" ]]
echo "Verified clean pinned IPN engine: $expected"
