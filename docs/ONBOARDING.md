# Institution onboarding (sandbox)

Invitation-only. Institutions generate their own keys; the operator never sees a private key.

## Operator, once
1. `CA_PASS_FILE=... ops/client-ca.sh init CA_DIR` creates the sandbox client CA (test-only, 1 year). Give `CA_DIR/ca.pem` to the gateways as their client trust anchor.
2. Generate the sandbox's own test-only scheme authority with `java kit/ParticipantKeygen.java AUTHORITY_DIR authority`. Pin its public keys in the witness and give them to institutions.

## Per institution
| Step | Who | Command |
| --- | --- | --- |
| Invite | Operator | `sandbox-admin invite SBX-NAME "Legal Name" BANK ops@example.com 7` prints a one-time token. Only its SHA-256 is stored. Send it over a separate channel. |
| Keys | Institution | `STOREPASS_FILE=... kit/client-certificate-request.sh SBX-NAME DIR` creates the TLS key and CSR. `java kit/ParticipantKeygen.java DIR` creates the ML-DSA-65 + ECDSA message keys. Send only `client.csr` and the `.spki` files. |
| Certificate | Operator | `ops/client-ca.sh sign CA_DIR client.csr client.pem SBX-NAME` issues a 1-year client certificate naming `urn:elepay:participant:SBX-NAME`, the identity every gateway connection is checked against. |
| Register | Operator | `sandbox-admin register TOKEN client.pem message-pq.spki message-ec.spki KEY_ID RESPONSE_KEY_DIR OUT_DIR` claims the invitation once. It then checks the certificate against the CA, attests the message keys under the sandbox scheme authority (bound to `elepay-ipn-sandbox-v1`), and creates the engine participant, certificate, key, attestation, rate limits, risk policy, a gateway login and the gateway's response keys, all in one transaction. The gateway password is written to `OUT_DIR/SBX-NAME.gateway-password` (0600). |
| Revoke | Operator | `sandbox-admin revoke SBX-NAME "reason"` calls the engine's emergency functions (disable the gateway, revoke the certificate and keys, revoke response keys), then closes the login. |

Every step is recorded in the append-only `sandbox.access_events`. Invitations expire within 30 days and can be used or withdrawn only once. Onboarding creates no liquidity: funding is a separate, signed step under the GH₵5 billion cap.

`tests/onboarding.sh` runs this whole flow in CI, including the refusals: a reused or unknown token, a certificate the sandbox CA did not issue, and attempts to tamper with the invitation or audit records.
