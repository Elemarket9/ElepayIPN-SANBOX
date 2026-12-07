# Institution dashboard

Each onboarded institution can give its staff a read-only web view of its own activity in the sandbox at
`https://SANDBOX_PUBLIC_HOST:18440`.

| Page | Shows |
|---|---|
| Overview | Opening balance, current position, reserved amounts, today's sent and received totals |
| Payments | Recent payments sent and received, with UETR, counterparty, amount and outcome |
| Reviews | Payments held for review and inquiries waiting on the institution |
| Settlement | Settled payments with the finality proof sequence number |
| Reconciliation | Opening balance, plus credits and minus debits, against the current position |

The dashboard cannot move money, change limits or see another institution's data.

## Giving someone access

An operator issues a one-time link for a named person at an onboarded institution:

```bash
runtime/admin.sh STATE_DIR dashboard-invite SBX-ALPHA-BANK treasury@alpha.example      # valid 7 days
runtime/admin.sh STATE_DIR dashboard-invite SBX-ALPHA-BANK treasury@alpha.example 2    # valid 2 days (1 to 30)
```

Send the printed link to that person over a channel you trust. Only the link's SHA-256 is stored.

The person opens the link, then:

1. chooses a password of at least 12 characters;
2. adds the displayed key to an authenticator app (any RFC 6238 app, such as Google Authenticator, Microsoft Authenticator or 1Password). The key is shown once.

The link stops working after one use.

## Signing in

A sign-in needs the email address, the password and the current six-digit code from the authenticator app.

## Security design

The user's instruction for this sandbox applies here as well: **no authorization decision is cached per session.** Every page
request calls `sandbox.dash_resolve(sha256(cookie))` in the database, and that call re-checks all of these:

- the session has not been signed out;
- the session has not been idle for more than 30 minutes;
- the session is not older than 12 hours;
- the user is still active;
- the institution is still active.

Revoking an institution (`admin.sh revoke`) or a user therefore takes effect on the very next request. A stolen cookie is
limited by the idle and absolute timeouts and by sign-out, and it never reaches money movement, which only bank-signed
messages through the mTLS gateway can do.

| Control | Setting |
|---|---|
| Password storage | PBKDF2-SHA256, 310,000 iterations, per-user salt; equal-time response for unknown emails |
| Second factor | TOTP (SHA-1, 30 s, 6 digits, ±1 step); each step accepted once per user (no replay) |
| Lockout | 5 failed sign-ins lock the account for 15 minutes |
| Session cookie | `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Strict`; only its SHA-256 is stored |
| Forms | Per-session CSRF token and an `Origin` check on every POST |
| Pages | `Content-Security-Policy: default-src 'none'` (no JavaScript), HSTS, `no-store`, `frame-ancestors 'none'` |
| Database | Own login `sbx_dashboard` with EXECUTE only on `SECURITY DEFINER` functions scoped to the session's institution; no table access |
| Audit | Every sign-up, sign-in, failure, lockout and sign-out is written to the append-only `sandbox.dashboard_events` |

The timeouts and lockout values are rows in `sandbox.dashboard_settings` and can be changed without editing code.

## Tests

`tests/network.sh` (locally) and the `compose` CI job (as deployed) run `DashboardCheck`. It signs up two people at two
institutions, then checks:

- each person sees only their own institution;
- the sender sees its settled payment;
- every page renders and reconciliation balances;
- a replayed code, a cross-site form and a forged session are refused;
- five failures lock the account;
- signing out ends the session in the database.
