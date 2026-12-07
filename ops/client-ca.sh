#!/usr/bin/env bash
# Operator side: the sandbox's own client-certificate authority (test-only; never a production CA).
#   ops/client-ca.sh init CA_DIR                 create the CA (EC P-256, 5 years) and export ca.pem
#   ops/client-ca.sh sign CA_DIR CLIENT.csr OUT PARTICIPANT   issue a 1-year client certificate (PEM) naming the institution
# The CA keystore password is read from CA_PASS_FILE (owner-only).
set -euo pipefail
cmd=${1:?init or sign}; dir=${2:?CA directory}
: "${CA_PASS_FILE:?CA_PASS_FILE must name an owner-only file holding the CA keystore password}"
umask 077; pass=$(cat "$CA_PASS_FILE")
case "$cmd" in
  init)
    mkdir -p "$dir"
    keytool -genkeypair -keystore "$dir/ca.p12" -storetype PKCS12 -storepass "$pass" -alias ca -keyalg EC -groupname secp256r1 \
      -dname "CN=ELEPAY IPN Sandbox Client CA (TEST ONLY)" -validity 1825 -ext bc:c=ca:true,pathlen:0 -ext ku:c=keyCertSign,cRLSign
    keytool -exportcert -rfc -keystore "$dir/ca.p12" -storepass "$pass" -alias ca -file "$dir/ca.pem"
    echo "Sandbox client CA ready: $dir/ca.pem" ;;
  sign)
    csr=${3:?client CSR}; out=${4:?output PEM}; participant=${5:?participant id}
    [[ "$participant" =~ ^SBX-[A-Z0-9][A-Z0-9-]{1,27}$ ]] || { echo "participant must look like SBX-NAME" >&2; exit 2; }
    keytool -gencert -rfc -keystore "$dir/ca.p12" -storepass "$pass" -alias ca -infile "$csr" -outfile "$out" -validity 365 \
      -ext ku:c=digitalSignature -ext eku=clientAuth -ext bc:c=ca:false -ext "SAN=uri:urn:elepay:participant:$participant"
    echo "Issued $out" ;;
  *) echo "Usage: client-ca.sh init|sign ..." >&2; exit 2 ;;
esac
