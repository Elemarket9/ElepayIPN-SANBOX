# Security evaluation pack

This document covers how the sandbox is tested, both by us (automated, on every pull request) and by outside
penetration testers (by agreement). The sandbox holds **synthetic money only**. A finding here is evidence about the
engine's controls, not a certification and not regulatory approval.

## 1. Automated pack (`tests/security.sh`)

The pack runs on every pull request in the `security` CI job, and locally against a fresh database. It builds a
three-institution network in production mode, then runs the four parts below.

### 1.1 Isolation attacks (`IsolationAttacks`)

One onboarded institution uses its own valid certificate and keys to attack another. The pack runs both directions.

| # | Attack | Expected | Result |
|---|---|---|---|
| 1 | pacs.008 naming the victim as the debtor agent, signed by the attacker | Admitted, then rejected (`bah_sender_mismatch`); nothing settles | Refused |
| 2 | Signed request claiming to be the victim, sent over the attacker's TLS identity | 403 | Refused |
| 3 | Attacker's certificate presented to the victim's gateway | 403 | Refused |
| 4 | No client certificate | TLS handshake fails | Refused |
| 5 | ML-DSA signature with one bit flipped | 403 | Refused |
| 6 | ECDSA signature removed (hybrid downgrade) | 400 | Refused |
| 7 | Body swapped after signing (1.00 signed, 900,000.00 sent) | 403 | Refused |
| 8 | Signed request ten minutes old (limit ±30 s) | 403 | Refused |
| 9 | Attacker answers a name enquiry addressed to the victim | Requester only ever sees the victim's answer | Refused |
| 10 | Read the status of the victim's own request | 404 | Refused |
| 11 | Attacker sends the victim's acceptance (pacs.002) for a payment to the victim | Rejected (`bah_sender_mismatch`); nothing settles until the victim answers | Refused |
| 12 | Replay a signed payment the victim already accepted | No second debit or credit | Refused |
| 13 | Pay more than the attacker holds | Rejected (`insufficient_prefund` or `transfer_limit`) | Refused |
| 14 | Overall: the victim's balance changes only by payments it accepted itself | Exact match | Holds |

Payment messages are admitted asynchronously (HTTP 202) and judged afterwards, so the pack follows each 202 to its final
status before deciding. A 202 is not counted as a breach by itself, and not as a refusal either.

### 1.2 Revocation

The operator revokes a third institution (`admin.sh revoke`). The pack then checks:

- that institution's still-valid certificate and keys are refused on their very next request;
- a dashboard session that was signed in before the revocation is refused on its very next page load. No authorization
  is cached per session (see [DASHBOARD.md](DASHBOARD.md)).

### 1.3 Crash drill (`RecoveryCheck`)

1. A burst of 1.00 GHS payments runs between two institutions. Each payment the gateway acknowledges is written to disk
   before the next one is sent.
2. After at least 60 acknowledgements, the drill sends SIGKILL to every network process and the client. It also crashes
   PostgreSQL (`pg_ctl stop -m immediate` locally, `docker kill` in CI).
3. The database and the network are restarted. The time until the gateways are listening again is reported, typically
   14 to 18 s on a 2-CPU machine.
4. The pack checks:
   - every acknowledged payment reaches a final outcome, so none is lost;
   - no hold is left on either institution;
   - the two institutions together still hold exactly what was funded;
   - the witness raises no alarm.

### 1.4 Backup and restore

The pack takes `pg_dump`, restores it into a new database, and compares the books between the live and restored
databases: journal and transfer counts, total opening balances, and a digest of the chain heads. It then runs the witness
against the restored copy and expects no alarm.

### Running it locally

```bash
# An empty PostgreSQL with TLS on 127.0.0.1:$SANDBOX_DB_PORT; PGUSER/PGPASSWORD for its superuser.
export SANDBOX_DB_PORT=55888 SANDBOX_DB_ROOTCERT=/path/to/server.crt
export SANDBOX_DB_CRASH="pg_ctl -D DATA stop -m immediate" SANDBOX_DB_RESTART="pg_ctl -D DATA start -w"   # optional
bash tests/security.sh
```

## 2. Findings from this round

| Finding | Severity | Status |
|---|---|---|
| After an institution was revoked, restarting the sandbox failed: `start.sh` still launched the revoked gateway, whose login is closed, and one process failing stops the network. Any reboot after a revocation would have taken the sandbox down. | High (availability) | Fixed: `start.sh` skips revoked institutions (`admin.sh revoked`) |
| After a crash, leftover signer sockets could make `start.sh` treat a signer as ready before it was | Medium (availability) | Fixed: stale sockets are removed at start |
| On a 2-CPU host, simultaneous start-up exceeded the engine's 5 s connection and pool timeouts. The pool timeout is also the driver's login timeout. | Medium (availability) | Fixed for the sandbox: 30 s by default (`SANDBOX_DB_CONNECT_TIMEOUT_SECONDS`, `SANDBOX_DB_POOL_CONNECTION_TIMEOUT_MS`) |
| `SyntheticBank` moved its event cursor before handling each event, so one failed call left later payments unanswered, holding funds until an inquiry | Medium (sample code banks may copy) | Fixed: the cursor moves only after an event is handled |
| `IpnClient.liquidity()` sent an empty body, which the engine's message format rejects | Low | Fixed |
| No isolation, impersonation, tampering, replay or overdraft attack succeeded | — | — |

## 3. Rules of engagement for outside penetration testers

### Scope

| In scope | Out of scope |
|---|---|
| Gateway ports 18443–18462 (mutual TLS) with the credentials issued to you | The host's SSH, the cloud account, and anything outside the published ports |
| The dashboard on port 18440 with the accounts issued to you | Denial-of-service floods and volumetric load beyond 50 requests per second per institution without prior agreement |
| Every engine control: authentication, signatures, isolation, finality, funding limits, settlement proofs | Social engineering of operators, Bank of Ghana, or other testers |
| Attacks from one test institution against another *you also control* | Attacks against institutions belonging to other organisations |
| Recovering anything about another institution's data, or creating unbacked money | Physical access |

### Accounts

- Each testing organisation gets **two** institutions (an attacker and a victim) through the normal invitation flow, plus
  one dashboard user per institution. You may ask for a third institution for revocation tests.
- The faucet funds test institutions with synthetic GHS only. Nothing in the sandbox is redeemable.

### Conduct

- **Testing windows** are agreed in writing in advance, with a named contact on each side who can be reached during the
  window.
- **Stop and report at once** if you see real personal data, a real bank's keys, a way to create money without a signed
  funding instruction, or a way to read or move another organisation's institution. Do not exploit it further.
- **Do not keep data** taken from the sandbox after the engagement, apart from what the report needs.
- **Destructive testing** (crashing services, filling disks, revoking keys) needs a separate sandbox instance; ask for one.
  The shared instance is used by other testers.

### Reporting

For each finding, send:

- what you did, with exact requests (`X-IPN-Request` ids help us find them in the logs);
- what you expected and what happened;
- impact in payment terms: whose money, how much, and whether it was settled, held or only visible.

Send reports to the security contact named in your engagement letter. We confirm receipt within two working days and
agree a disclosure date with you. We fix findings in the open: each fix lands with a test in this pack, so it stays
fixed.

### What we provide

- The institution bundles (certificate, message keys, gateway CA, response keys) from the quick start or the invitation
  flow.
- The client SDK ([SDK.md](SDK.md)), including `IpnClient.prepare(..., Forgery)` and `dispatch(..., false)`, which send
  deliberately malformed or forged requests.
- On request: the scheme authority's public keys, so you can verify settlement proofs independently.
