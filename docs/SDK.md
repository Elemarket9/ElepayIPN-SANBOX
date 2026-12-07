# Client SDK and simulated banks (`client/`)

`IpnClient` connects one institution to its gateway. It uses mutual TLS with the institution's certificate, signs every request with its ML-DSA-65 + ECDSA keys, and verifies every response signature. `IpnClient.Config.fromBundle(dir)` reads a quick-start bundle.

```java
var client = new IpnClient(IpnClient.Config.fromBundle(Path.of("SBX-DEMO-BANK")));
var credit = Iso.credit(client.participant(), "SBX-DEMO-WALLET", new BigDecimal("250.00"),
        "Ama Mensah", "DEMO-BANK-000001", "Kofi Boateng", "DEMO-WALLET-000001");
client.submit("pacs.008", credit.envelope());
String outcome = client.awaitOutcome(credit.uetr(), Duration.ofSeconds(60));   // TRANSFER_SETTLED or TRANSFER_REJECTED
```

| Call | Endpoint | Purpose |
| --- | --- | --- |
| `submit(op, envelope)` | `POST /v1/messages` | pacs.008 credit, pacs.002 answer, pacs.004 return, pacs.028 inquiry |
| `status(requestId)` | `/v1/requests/status` | processing state of one request |
| `events(cursor)` / `awaitOutcome(uetr, timeout)` | `/v1/events` | reserved, settled, rejected and inquiry events for your transfers |
| `delivery(uetr)` | `/v1/delivery` | the signed pacs.008 sent to you, so you can answer it |
| `participants()` | `/v1/participants` | directory of funded institutions |
| `nameEnquiry`, `nameEnquiryStatus`, `pendingLookups`, `answerLookup` | `/v1/cop/*` | Confirmation of Payee in both directions |
| `liquidity()`, `liquidityAlerts(cursor)` | `/v1/liquidity*` | your balance and low-balance alerts |
| `settlementProof(uetr)` | `/v1/settlement-proof` | proof you can verify with `SettlementVerifier` and the scheme authority's public keys only |
| `prepare(path, op, body, Forgery)` / `dispatch(prepared, verify)` | any | security testing: send a forged, tampered, stale or replayed request and read the raw reply (see [SECURITY-EVALUATION.md](SECURITY-EVALUATION.md)) |

Payment messages are admitted asynchronously: HTTP 202 means the gateway accepted the message for processing, not that
the payment is valid. Follow `status(requestId)` to its final state (`error` is set when it was rejected), or wait for the
outcome event.

`Iso.credit`, `Iso.answer` and `Iso.readCredit` build and read the messages the sandbox profile accepts.

`SyntheticBank BUNDLE [PAYMENTS_PER_MINUTE RECEIVER...]` runs a simulated institution:
- **Customers:** 500 invented customers, with no real people or Ghana Card numbers.
- **Incoming credits:** accepts credits to its accounts and rejects unknown accounts with AC01.
- **Name lookups:** answers lookups for its accounts.
- **Outgoing traffic:** can optionally send payments to other institutions.

`NetworkCheck` is the end-to-end smoke test the CI runs against the hosted stack.

When verifying settlement proofs, run with `IPN_ENV=production IPN_NETWORK_ID=elepay-ipn-sandbox-v1` so the verifier uses the sandbox network's signing domain.
