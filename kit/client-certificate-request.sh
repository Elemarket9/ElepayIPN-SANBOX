#!/usr/bin/env bash
# Institution side: create the mutual-TLS client key (stays here) and a certificate request for the sandbox CA.
# Usage: kit/client-certificate-request.sh PARTICIPANT OUTPUT_DIR      (store password is read from STOREPASS_FILE)
set -euo pipefail
participant=${1:?participant id, e.g. SBX-ACME-BANK}; out=${2:?output directory}
[[ "$participant" =~ ^SBX-[A-Z0-9][A-Z0-9-]{1,27}$ ]] || { echo "participant must look like SBX-NAME" >&2; exit 2; }
: "${STOREPASS_FILE:?STOREPASS_FILE must name an owner-only file holding the keystore password}"
mkdir -p "$out"; umask 077
pass=$(cat "$STOREPASS_FILE")
keytool -genkeypair -keystore "$out/client.p12" -storetype PKCS12 -storepass "$pass" -alias client \
  -keyalg EC -groupname secp256r1 -dname "CN=$participant,O=ELEPAY IPN Sandbox Participant" -validity 365
keytool -certreq -keystore "$out/client.p12" -storepass "$pass" -alias client -file "$out/client.csr"
echo "Send $out/client.csr to the sandbox operator; keep $out/client.p12 private."
