# Synthetic funding (sandbox)

Synthetic liquidity comes from one place: a stand-in settlement agent's signed instructions, applied through a gate that checks them first, under a ceiling the database enforces.

| Role | Holds | Does |
| --- | --- | --- |
| Scheme authority (test-only) | `authority-*.pk8` | Attests the agent's keys to the engine's fixed `SETTLEMENT-AGENT` identity: `SettlementAgent attest` |
| Settlement agent (test-only) | `agent-*.pk8` | Signs `FUND` and `DEFUND` instructions and daily settlement-account statements: `SettlementAgent fund` and `SettlementAgent statement` |
| Funding operator | owner login, pinned authority public keys | `FundingGate apply` verifies both agent signatures and the attestation **before** the database. It funds only onboarded, unrevoked institutions, then calls `ipn_apply_funding`. `FundingGate record-statement` does the same for statements. |
| Database | GH₵5,000,000,000.00 budget row | Serialises every instruction against the ceiling in the same transaction (`install-sandbox-cap.sql`) |
| Witness | pinned authority public keys | Recomputes every balance from signed funding, and checks statements against it (engine V044, V069) |

All signatures are bound to `elepay-ipn-sandbox-v1`, so nothing signed for the sandbox verifies on another network. Each applied instruction is recorded in `sandbox.access_events`.

`tests/funding.sh` runs in CI. It fills exactly to GH₵5bn, refuses one pesewa more, and refuses each of these without touching the database: a forged agent, a replayed instruction, funding for a non-institution, and a forged statement.
