# Sourced by the runtime scripts. Works from a repository checkout (after building) or the container image (/opt/ipn).
_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [[ -f /opt/ipn/engine/ipn-app.jar ]]; then
  SANDBOX_ENGINE=/opt/ipn/engine; SANDBOX_JARS=/opt/ipn/sandbox
else
  SANDBOX_ENGINE=$_root/engine/ipn-app/target; SANDBOX_JARS=$_root
fi
jar_of() { compgen -G "$SANDBOX_JARS/$1" | head -1 || true; }
SANDBOX_SIGNER_JAR=$(jar_of "sandbox-signer*.jar"); [[ -n "$SANDBOX_SIGNER_JAR" ]] || SANDBOX_SIGNER_JAR=$(jar_of "signer/target/sandbox-signer*.jar")
SANDBOX_CP="$SANDBOX_ENGINE/ipn-app.jar:$SANDBOX_ENGINE/lib/*:$(jar_of "sandbox-admin*.jar")$(jar_of "admin/target/sandbox-admin*.jar"):$(jar_of "sandbox-client*.jar")$(jar_of "client/target/sandbox-client*.jar"):$(jar_of "sandbox-dashboard*.jar")$(jar_of "dashboard/target/sandbox-dashboard*.jar"):$SANDBOX_SIGNER_JAR"
SANDBOX_MIGRATIONS=${SANDBOX_MIGRATIONS:-$_root/engine/ipn-schema/src/main/resources/db/migration}
[[ -d /opt/ipn/migrations ]] && SANDBOX_MIGRATIONS=/opt/ipn/migrations
SANDBOX_SQL=$_root/sql; SANDBOX_KIT=$_root/kit; SANDBOX_OPS=$_root/ops
sbx() { IPN_ENV=production IPN_NETWORK_ID=elepay-ipn-sandbox-v1 java -cp "$SANDBOX_CP" "$@"; }
export SANDBOX_CP
