# Institutional sandbox acceptance gates

The pinned engine is built unchanged. The sandbox is a separate trust domain, elepay-ipn-sandbox-v1, with an isolated database and synthetic-only participants. The funding overlay serializes net issuance at GHS 5 billion. It does not change the upstream funding function, participant authentication, monetary functions, or role privileges.

## Before deployment (HOLD)

- Dedicated PostgreSQL cluster, restricted logins, authenticated TLS, separate network identity provisioned on a fresh database.
- Distinct test-only trust roots, participant-generated signing keys and certificates, no production keys. Independent scheme authority, settlement agent and witness. Use production-path entry points and preserve upstream production gates; no public development listeners. PKCS#11-capable signing infrastructure must be validated independently.
- An independently authenticated funding operator must verify both funding signatures and the attestation before application. The upstream SQL owner-only function does not itself verify ML-DSA/ECDSA; the external witness provides detective evidence. Do not expose owner credentials or the funding function to participants. Build and test a restricted, authenticated issuance service before onboarding; test concurrent funding and witness recovery.
- Implement invitation-based participant onboarding, access revocation, isolated gateways, signed response verification, and consent-safe synthetic identity fixtures. No real Ghana Card data.
- Run full upstream integration and security suites, production-gated end-to-end settlement and crash tests against the sandbox; independently review cap concurrency, backup/restore and recovery checkpoint coverage.
- Keep any penetration-test environment disposable and separate from shared partner integration.
- No real money, cash-out, live provider credentials, public database port, or deployment until explicit acceptance.

This is a foundation, not an operational payment network, independent certification, or evidence of regulatory authorization.
