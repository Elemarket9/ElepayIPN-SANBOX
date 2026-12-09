#!/usr/bin/env bash
# No database or Java required: mock the entrypoint's external commands.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/runtime"
export TRACE="$tmp/trace"
export PATH="$tmp/bin:$PATH"
export SANDBOX_PUBLIC_HOST=localhost SANDBOX_DEMO=1
cat > "$tmp/bin/pg_isready" <<'EOF'
#!/bin/bash
exit 0
EOF
cat > "$tmp/runtime/init.sh" <<'EOF'
#!/bin/bash
echo init >> "$TRACE"
printf 'SANDBOX_PUBLIC_HOST=%q\n' "$2" > "$1/sandbox.env"
EOF
cat > "$tmp/runtime/quickstart.sh" <<'EOF'
#!/bin/bash
echo "quickstart $2" >> "$TRACE"
EOF
cat > "$tmp/runtime/faucet.sh" <<'EOF'
#!/bin/bash
echo "faucet $2" >> "$TRACE"
[[ "${FAIL_FUNDING:-0}" != 1 ]]
EOF
cat > "$tmp/runtime/start.sh" <<'EOF'
#!/bin/bash
echo start >> "$TRACE"
EOF
chmod +x "$tmp/bin/"* "$tmp/runtime/"*
# Substitute only container-specific filesystem locations.
sed -e "s|/var/lib/ipn/state|$tmp/state|g" -e "s|/opt/ipn/runtime|$tmp/runtime|g" "$root/runtime/container-entrypoint.sh" > "$tmp/entrypoint"
run() { bash "$tmp/entrypoint"; }
fresh() { rm -rf "$tmp/state"; mkdir "$tmp/state"; echo pinned > "$tmp/state/db-root.pem"; : > "$TRACE"; }
fresh
run
[[ $(grep -c '^faucet ' "$TRACE") == 2 && ! -e "$tmp/state/.bootstrap-in-progress" ]]
run
[[ $(grep -c '^faucet ' "$TRACE") == 2 && $(grep -c '^start$' "$TRACE") == 2 ]]
echo 'PASS: clean restart does not reissue demo funds'
if SANDBOX_PUBLIC_HOST=other.example run; then echo 'FAIL: host mismatch allowed' >&2; exit 1; fi
[[ $(grep -c '^start$' "$TRACE") == 2 ]]
echo 'PASS: existing TLS hostname mismatch fails closed'
fresh
if FAIL_FUNDING=1 run; then echo 'FAIL: bootstrap failure ignored' >&2; exit 1; fi
[[ -e "$tmp/state/.bootstrap-in-progress" ]]
if run; then echo 'FAIL: interrupted bootstrap resumed' >&2; exit 1; fi
[[ $(grep -c '^faucet ' "$TRACE") == 1 ]]
! grep -q '^start$' "$TRACE"
echo 'PASS: interrupted funding refuses restart without reissuing or serving partial state'
