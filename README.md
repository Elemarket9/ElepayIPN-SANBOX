# ELEPAY IPN institutional sandbox

**Synthetic funds only — not a live payment network.** Independent sandbox repository for integration and authorized security evaluation. The original ELEPAY-IPN is read-only upstream.

Engine baseline: [bac3a4d59e620ba8f3030e6e7bc095109c8caf50](https://github.com/Elemarket9/ELEPAY-IPN/commit/bac3a4d59e620ba8f3030e6e7bc095109c8caf50). It includes participant default and exit, liquidity alerts, the dispatch queue, fees and statistics, settlement-account reconciliation, the restored clearing-worker boundary (#78), and the `provider` signing backend (#80). Upstream is pinned, not automatically synchronized.

Target total net synthetic issuance ceiling: **GHS 5,000,000,000.00**. No production credentials, real account information, real Ghana Card data or live settlement connections. Keep the existing production guards, domain-bound signatures and independent authority intact. Do not expose the development gateway.

Status: the full stack runs end to end in CI (containers, production mode, synthetic funds). It is not deployed yet: see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). No real funds, ever.

## Sandbox signer (`signer/`)

The engine's production services sign with keys held in a device. Java 25's PKCS#11 bridge cannot sign ML-DSA, so the engine reaches devices through a registered JCA provider (`IPN_*_BACKEND=provider`, engine #80). In the sandbox, that provider is `ElepaySandboxSigner`: a separate signer process (`SignerDaemon`) holds **test-only** ML-DSA-65 and ECDSA keys in its own owner-only volume and signs over a Unix socket. It requires a PIN and checks algorithms against each key. The engine only ever holds non-exportable handles. This gives process and file-permission separation, not hardware protection. Never point it at a live network.

```
java -cp sandbox-signer.jar com.elepay.sandbox.signer.SignerDaemon /var/lib/ipn-signer /run/ipn-signer/signer.sock /run/secrets/signer-pin response-pq:ML-DSA-65 response-ec:EC
# engine JVM: security.provider.N=com.elepay.sandbox.signer.SandboxSignerProvider /run/ipn-signer/signer.sock
# IPN_RESPONSE_BACKEND=provider IPN_RESPONSE_PROVIDER=ElepaySandboxSigner IPN_RESPONSE_KEYSTORE_TYPE=SandboxSigner
```

## Onboarding (`admin/`, `kit/`, `ops/`)

Invitation-only onboarding: see [docs/ONBOARDING.md](docs/ONBOARDING.md). Institutions generate their own TLS and message keys with `kit/`. The operator issues client certificates with `ops/client-ca.sh` and registers institutions with `sandbox-admin`, which records the engine participant, certificate, attested key, gateway login and response keys in one transaction. Revocation goes through the engine's own emergency functions.

## Hosting, SDK and simulated banks

- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md): one-host Docker Compose deployment, operator commands, and what is relaxed compared with production.
- [docs/SDK.md](docs/SDK.md): `IpnClient` for institutions, ISO 20022 helpers, `SyntheticBank`, and the `NetworkCheck` smoke test.
- `runtime/`: `init.sh`, `quickstart.sh`, `faucet.sh`, `admin.sh` and `start.sh`. They work from a checkout or inside the image.

## Institution dashboard (`dashboard/`)

A read-only web view for each institution's staff on port 18440: overview, payments, reviews, settlement and
reconciliation. Access is by an invitation link, then a password and an authenticator app. Every request re-checks the session,
user and institution in the database, with nothing cached per session. See [docs/DASHBOARD.md](docs/DASHBOARD.md).

## Security evaluation (`tests/security.sh`)

Covers isolation attacks between institutions, revocation, a crash drill (SIGKILL of every service and the database),
and backup and restore. It runs in CI on every pull request. Rules of engagement for outside penetration testers and the
findings so far are in [docs/SECURITY-EVALUATION.md](docs/SECURITY-EVALUATION.md).
