# Hosting the sandbox on one Linux server

Synthetic funds only. One host runs PostgreSQL and the full engine in **production mode**:

- the finality signer;
- the independent authority;
- the outside witness;
- for every institution, a gateway (mutual TLS 1.3), a clearing worker and its own sandbox signer.

## Start
```
cp deploy/sandbox.env.example deploy/.env       # set SANDBOX_DB_PASSWORD and SANDBOX_PUBLIC_HOST
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d --build
```
On first start the network container:
1. initialises the database, service logins and test-only keys and certificate authorities (`runtime/init.sh`);
2. with `SANDBOX_DEMO=1`, quick-starts `SBX-DEMO-BANK` (port 18443) and `SBX-DEMO-WALLET` (18444) and gives each GH₵10 million;
3. with `SANDBOX_SYNTHETIC=1`, runs both as simulated banks that answer payments and name lookups.

Open port 18440 (dashboard, see [DASHBOARD.md](DASHBOARD.md)) and ports 18443–18462 to testers only, and keep everything else closed. The database listens on 127.0.0.1 inside the containers' shared network namespace and is never published.

## Restricted VPS profile (2 vCPU / 4 GiB RAM)

This optional profile is for a fresh, invitation-only, synthetic sandbox. It keeps every engine role, independent authority, witness and signer, and preserves TLS and signed messages. It does not change the upstream engine. Use Docker Compose 2.24.4 or newer (the port list uses `!override`).

```sh
# On a trusted build machine with more RAM, build the image from the pinned engine submodule.
git submodule update --init --recursive
docker compose -f deploy/docker-compose.yml --env-file deploy/.env build network
# Transfer the resulting image to the VPS with docker save/load if building there is too expensive.
# On the VPS (with the same checkout, environment and image):
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.restricted.yml --env-file deploy/.env up -d --no-build
```

Use a newly initialised sandbox volume: the profile issues certificates for `localhost`, rather than the public VPS name. Do not reuse a volume with certificates issued for another host or delete an existing volume to change its identity. Only the two demo gateways and dashboard are published, bound to the VPS loopback. The PostgreSQL listener remains private. With an authorised SSH account, forward the three ports from your local workstation:

```sh
ssh -N -L 127.0.0.1:18440:127.0.0.1:18440 -L 127.0.0.1:18443:127.0.0.1:18443 -L 127.0.0.1:18444:127.0.0.1:18444 USER@VPS
```

Open `https://localhost:18440` using the sandbox gateway CA and an invitation. Clients use their individual bundles and the corresponding localhost gateway port; do not disable certificate or hostname verification. Do not expose these ports externally or share demo private keys with unauthorised parties. The SSH-only configuration requires no public HTTP, HTTPS or outbound mail. Public institutional HTTPS access is a separate deployment task.

The initial container memory ceilings are 2700 MiB (network) and 640 MiB (PostgreSQL), leaving approximately 756 MiB on a 4-GiB host before other overhead. JVM maximum heap defaults to 128 MiB per Java process with Serial GC and two active processors; PostgreSQL uses 96 MB shared buffers and 2 MB work memory. These are **starting budgets, not capacity claims** (verified at ~1.2 GiB combined RSS across both containers during cold start, demo traffic, and SIGKILL recovery on 2 vCPU). Tune via the `SANDBOX_*_MEMORY_LIMIT`, `SANDBOX_JAVA_TOOL_OPTIONS`, `SANDBOX_POSTGRES_SHARED_BUFFERS` and `SANDBOX_POSTGRES_WORK_MEM` environment variables. The demo pair answers payments but does not generate background payment traffic. The profile does not support adding more externally reachable gateways without updating the tunnel and resource plan.

Before inviting partners, verify successful cold start, both synthetic banks responding, signed end-to-end settlement and rejection, crash/restart recovery and conservation, dashboard authentication, and stable memory and CPU under demo traffic. Check `docker stats --no-stream`, container OOM/restarts, database connections and runtime logs. If memory is inadequate, adjust the deployment or use a larger VPS; do not disable a security role or TLS check to fit the host.

## Operate
Run inside the network container (`docker compose exec network bash`):

| Task | Command |
| --- | --- |
| Add an institution (sandbox shortcut) | `/opt/ipn/runtime/quickstart.sh /var/lib/ipn/state SBX-NAME "Legal Name" BANK 18445`, then restart the `network` service. The bundle to hand over is in `state/bundles/SBX-NAME`. |
| Invite one that brings its own keys | `/opt/ipn/runtime/admin.sh /var/lib/ipn/state invite ...` (see [ONBOARDING.md](ONBOARDING.md)) |
| Test money | `/opt/ipn/runtime/faucet.sh /var/lib/ipn/state SBX-NAME 1000000` (up to `SANDBOX_FAUCET_ALLOWANCE` per institution; GH₵5bn across the network) |
| Revoke access | `/opt/ipn/runtime/admin.sh /var/lib/ipn/state revoke SBX-NAME "reason"` |
| Logs | `state/logs/*.log` (one per process; JSON audit lines) |

Revoked institutions keep their files, but `start.sh` gives them no gateway or worker on the next start.

On a small VM every service opens its database connections at the same moment. The sandbox therefore allows 30 s for a
connection (`SANDBOX_DB_CONNECT_TIMEOUT_SECONDS`, `SANDBOX_DB_POOL_CONNECTION_TIMEOUT_MS`; the engine's maximum is 60 s)
instead of the engine's 5 s default.

## What is relaxed compared with production
| Area | Sandbox | Production |
| --- | --- | --- |
| Signing keys for gateways and finality | Software keys in separate signer processes (`signer/`) | Hardware security modules through a vendor provider |
| Hosts | One host and container, separate processes | Separate hosts and administrators per zone |
| Database TLS | Self-signed certificate on loopback (`verify-full` still enforced) | CA-issued, off-host |
| Name confirmation before a credit | Optional (`SANDBOX_REQUIRE_NAME_CONFIRMATION=1` to require it) | Required |
| Fraud thresholds and rate limits | Relaxed defaults per institution | Rulebook values |
| Certificates and message keys | 1 year; quick-start can generate them for the institution | Generated by the institution; shorter lifetimes |

These are kept as in production, so test findings carry over:
- Banks are isolated from each other's data and money.
- Every payment needs the banks' own signatures.
- The independent authority, finality and witness all run.
- Money comes only from signed funding under the GH₵5bn ceiling.
- The engine runs its real production code.

## Interrupted bootstrap and simulator supervision

An interrupted first-time initialisation or funding leaves `.bootstrap-in-progress` in the state volume. Startup fails closed; inspect the database, funding journal and state before recovery. Do not delete the marker just to force startup. Use a known consistent backup or a separate fresh synthetic environment. A persisted certificate host differing from the configured host also prevents startup. Only active built-in demo identities run as simulated banks. Run `bash tests/bootstrap-regression.sh` for shell-level regression checks; the real network security suite remains mandatory.
