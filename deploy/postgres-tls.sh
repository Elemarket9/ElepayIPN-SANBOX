#!/usr/bin/env bash
# Runs once inside the postgres container on first initialisation: a test-only TLS certificate for 127.0.0.1, so the
# engine's production services can connect with sslmode=verify-full. The network container shares this loopback and
# reads the certificate from the TLS handshake (runtime/container-entrypoint.sh).
set -euo pipefail
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1825 -subj /CN=127.0.0.1 \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" -keyout "$PGDATA/server.key" -out "$PGDATA/server.crt" 2>/dev/null
chmod 600 "$PGDATA/server.key"
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "ALTER SYSTEM SET ssl=on" -c "ALTER SYSTEM SET max_connections=300"
