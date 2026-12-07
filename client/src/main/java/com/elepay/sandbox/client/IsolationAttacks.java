package com.elepay.sandbox.client;

import com.elepay.sandbox.client.IpnClient.Forgery;
import java.math.BigDecimal;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Institution isolation attacks for the security evaluation pack. One onboarded institution (the attacker) uses its
 * own legitimate credentials to try to reach, spend, impersonate or answer for another (the victim). Every attack must
 * be refused, and the victim's balance must not move except through payments it accepted itself.
 *
 * Usage: IsolationAttacks ATTACKER_BUNDLE VICTIM_BUNDLE
 * Exit status 0 only when every attack was refused. Prints one REFUSED or BREACH line per attack, then a summary.
 * Moves at most 2.00 GHS of sandbox money (two 1.00 payments the victim accepts).
 */
public final class IsolationAttacks {
    private IsolationAttacks() {}
    record Result(String attack, boolean refused, String evidence) {}
    private static final List<Result> results = new ArrayList<>();
    private static final byte[] ZERO = {(byte) '0'};   // the body the engine expects for ipn.liquidity

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && "--revoked".equals(args[0])) { revoked(Path.of(args[1])); return; }
        if (args.length != 2) { System.err.println("Usage: IsolationAttacks ATTACKER_BUNDLE VICTIM_BUNDLE | --revoked BUNDLE"); System.exit(2); }
        var attackerConfig = IpnClient.Config.fromBundle(Path.of(args[0])); var victimConfig = IpnClient.Config.fromBundle(Path.of(args[1]));
        var a = new IpnClient(attackerConfig); var v = new IpnClient(victimConfig);
        String A = a.participant(), V = v.participant();
        var victimBank = new SyntheticBank(v, 20, 11);
        String account = victimBank.customers().keySet().iterator().next(), name = victimBank.customers().get(account);
        BigDecimal victimStart = available(v);

        // 1. Spend the victim's money: a pacs.008 naming the victim as the debtor agent, signed by the attacker.
        var spoof = Iso.credit(V, A, new BigDecimal("1000.00"), "Victim Customer", "V-1", "Attacker Customer", "A-1");
        var r = a.dispatch(a.prepare("/v1/messages", "pacs.008", spoof.envelope(), Forgery.NONE), false);
        record("pacs.008 with the victim as debtor, signed by the attacker", r.status() >= 400 || (rejected(a, r) && !settles(a, spoof.uetr())), verdict(a, r));

        // 2. Claim to be the victim in the signed request, over the attacker's own TLS identity.
        r = a.dispatch(a.prepare("/v1/liquidity", "ipn.liquidity", ZERO, Forgery.claiming(V)), false);
        record("request claiming to be the victim over the attacker's certificate", r.status() >= 400 && !r.body().contains("\"available\""), r);

        // 3. Use the attacker's certificate on the victim's gateway.
        var crossed = new IpnClient(new IpnClient.Config(victimConfig.gateway(), A, attackerConfig.keyId(), attackerConfig.network(),
            attackerConfig.pqKey(), attackerConfig.ecKey(), attackerConfig.clientP12(), attackerConfig.clientPassword(),
            attackerConfig.gatewayCa(), attackerConfig.responsePq(), attackerConfig.responseEc()));
        record("attacker's certificate on the victim's gateway", refusedOrFailed(() -> crossed.dispatch(crossed.prepare("/v1/liquidity", "ipn.liquidity", ZERO, Forgery.NONE), false)));

        // 4. No client certificate at all.
        record("victim's gateway without a client certificate", refusedOrFailed(() -> anonymous(victimConfig)));

        // 5-8. Tampered and stale signatures.
        r = a.dispatch(a.prepare("/v1/liquidity", "ipn.liquidity", ZERO, Forgery.flippedPq()), false);
        record("ML-DSA signature with one bit flipped", r.status() >= 400, r);
        r = a.dispatch(a.prepare("/v1/liquidity", "ipn.liquidity", ZERO, Forgery.droppedEc()), false);
        record("ECDSA signature removed (hybrid downgrade)", r.status() >= 400, r);
        var honest = Iso.credit(A, V, new BigDecimal("1.00"), "Attacker Customer", "A-1", name, account);
        var inflated = Iso.credit(A, V, new BigDecimal("900000.00"), "Attacker Customer", "A-1", name, account);
        r = a.dispatch(a.prepare("/v1/messages", "pacs.008", inflated.envelope(), Forgery.signing(honest.envelope())), false);
        record("body swapped after signing (1.00 signed, 900,000.00 sent)", r.status() >= 400, r);
        r = a.dispatch(a.prepare("/v1/liquidity", "ipn.liquidity", ZERO, Forgery.at(Instant.now().minus(Duration.ofMinutes(10)))), false);
        record("signed request ten minutes old", r.status() >= 400, r);

        // 9. Answer a name enquiry addressed to the victim.
        var enquiry = a.nameEnquiry(V, account);
        String lookupId = null;
        for (int i = 0; i < 20 && lookupId == null; i++) {
            var m = Pattern.compile("\"lookupId\":\"([0-9a-f-]{36})\",\"requester\":\"" + Pattern.quote(A) + "\"").matcher(v.pendingLookups(1).body());
            if (m.find()) lookupId = m.group(1);
        }
        if (lookupId == null) record("answer a name enquiry addressed to the victim", false, "setup: enquiry " + enquiry.status() + " never reached the victim");
        else {
            r = a.dispatch(a.prepare("/v1/cop/answer", "ipn.cop.answer", (lookupId + "|FOUND|TWFsbG9yeQ==").getBytes(), Forgery.NONE), false);
            Thread.sleep(2000);
            var legit = v.answerLookup(lookupId, name);
            String seen = null;
            for (int i = 0; i < 20 && seen == null; i++) {
                var st = a.nameEnquiryStatus(enquiry.requestId(), 1);
                if (st.body().contains("\"FOUND\"")) seen = st.field("name");
            }
            record("attacker answers a name enquiry addressed to the victim", name.equalsIgnoreCase(String.valueOf(seen)),
                "forged answer HTTP " + r.status() + "; victim's own answer HTTP " + legit.status() + "; requester was told '" + seen + "'");
        }

        // 10. Read the victim's request status.
        var victimRequest = v.liquidity().requestId();
        r = a.dispatch(a.prepare("/v1/requests/status", "ipn.status", victimRequest.toString().getBytes(), Forgery.NONE), false);
        record("read the status of the victim's own request", r.status() >= 400 || !r.body().contains(victimRequest.toString()), r);

        // 11. Accept a payment on the victim's behalf, before the victim has seen it.
        var pending = Iso.credit(A, V, new BigDecimal("1.00"), "Attacker Customer", "A-1", name, account);
        a.submit("pacs.008", pending.envelope());
        Thread.sleep(1000);
        r = a.dispatch(a.prepare("/v1/messages", "pacs.002", Iso.answer(V, pending, true, null), Forgery.NONE), false);
        boolean settledByForgery = settles(a, pending.uetr());
        record("attacker sends the victim's acceptance (pacs.002) for a payment to the victim", !settledByForgery && (r.status() >= 400 || rejected(a, r)),
            verdict(a, r) + "; settled before the victim answered: " + settledByForgery);

        // The victim's core banking now runs; the pending payment and one honest payment settle normally.
        var serving = Thread.ofVirtual().start(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                try { victimBank.serveOnce(); Thread.sleep(100); } catch (InterruptedException e) { return; } catch (Exception e) { System.err.println("victim bank: " + e.getMessage()); }
            }
        });
        try {
            String pendingOutcome = a.awaitOutcome(pending.uetr(), Duration.ofSeconds(60));
            // 12. Replay a payment the victim accepted.
            var paid = Iso.credit(A, V, new BigDecimal("1.00"), "Attacker Customer", "A-1", name, account);
            var once = a.prepare("/v1/messages", "pacs.008", paid.envelope(), Forgery.NONE);
            a.dispatch(once, true);
            UUID uetr = paid.uetr();
            String outcome = a.awaitOutcome(uetr, Duration.ofSeconds(60));
            BigDecimal afterFirst = available(v);
            r = a.dispatch(once, false);
            Thread.sleep(3000);
            BigDecimal afterReplay = available(v);
            record("replay of a signed payment the victim accepted", afterReplay.compareTo(afterFirst) == 0,
                "replay HTTP " + r.status() + "; victim balance " + afterFirst + " -> " + afterReplay);

            // 13. Pay more than the attacker holds.
            var tooMuch = Iso.credit(A, V, available(a).add(BigDecimal.ONE), "Attacker Customer", "A-1", name, account);
            r = a.dispatch(a.prepare("/v1/messages", "pacs.008", tooMuch.envelope(), Forgery.NONE), false);
            record("payment larger than the attacker's available balance", r.status() >= 400 || (rejected(a, r) && !settles(a, tooMuch.uetr())), verdict(a, r));

            // The victim's balance moved only by the payments it accepted itself.
            BigDecimal expected = victimStart.add("TRANSFER_SETTLED".equals(pendingOutcome) ? BigDecimal.ONE : BigDecimal.ZERO)
                .add("TRANSFER_SETTLED".equals(outcome) ? BigDecimal.ONE : BigDecimal.ZERO);
            BigDecimal end = available(v);
            record("victim balance changed only by payments it accepted", end.compareTo(expected) == 0, "start " + victimStart + ", expected " + expected + ", end " + end);
        } finally { serving.interrupt(); }

        long breaches = results.stream().filter(x -> !x.refused()).count();
        System.out.println((breaches == 0 ? "PASS" : "FAIL") + ": " + (results.size() - breaches) + " of " + results.size() + " isolation attacks refused (" + A + " against " + V + ")");
        if (breaches > 0) System.exit(1);
    }

    /** A revoked institution's still-valid certificate and keys must be refused on its very next request. */
    static void revoked(Path bundle) throws Exception {
        var c = new IpnClient(IpnClient.Config.fromBundle(bundle));
        record("revoked institution reads its liquidity", refusedOrFailed(() -> c.dispatch(c.prepare("/v1/liquidity", "ipn.liquidity", ZERO, Forgery.NONE), false)));
        record("revoked institution sends a payment", refusedOrFailed(() -> c.dispatch(c.prepare("/v1/messages", "pacs.008",
            Iso.credit(c.participant(), "SBX-NOBODY", BigDecimal.ONE, "Revoked", "R-1", "Nobody", "N-1").envelope(), Forgery.NONE), false)));
        boolean ok = results.stream().allMatch(Result::refused);
        System.out.println((ok ? "PASS" : "FAIL") + ": revoked institution " + c.participant() + " refused on its next request");
        if (!ok) System.exit(1);
    }

    /**
     * Native messages are admitted asynchronously (HTTP 202) and judged afterwards, so a 202 is not yet a verdict: this
     * follows the request to its final status. Returns the gateway's status body (or the original reply when refused).
     */
    private static final java.util.Map<UUID, String> verdicts = new java.util.HashMap<>();
    private static String finalStatus(IpnClient c, IpnClient.Reply r) throws Exception {
        if (r.status() >= 400) return null;
        if (verdicts.containsKey(r.requestId())) return verdicts.get(r.requestId());
        String body = null;
        for (int i = 0; i < 60; i++) {
            var st = c.status(r.requestId());
            body = st.status() + " " + st.body();
            if (st.status() != 202) break;
            Thread.sleep(500);
        }
        verdicts.put(r.requestId(), body);
        return body;
    }
    /** True when the asynchronously admitted request ended with an error or a rejection status. */
    private static boolean rejected(IpnClient c, IpnClient.Reply r) throws Exception {
        String body = finalStatus(c, r);
        return body == null || !body.contains("\"error\":null") || body.contains("\"RJCT\"");
    }
    private static String verdict(IpnClient c, IpnClient.Reply r) throws Exception {
        String body = finalStatus(c, r);
        return "HTTP " + r.status() + (body == null ? " " + abbreviate(r.body()) : " -> final status " + abbreviate(body));
    }

    private static BigDecimal available(IpnClient c) throws Exception { return new BigDecimal(c.liquidity().field("available")); }
    /** True when the transfer reaches TRANSFER_SETTLED within five seconds. */
    private static boolean settles(IpnClient c, UUID uetr) throws Exception {
        try { return "TRANSFER_SETTLED".equals(c.awaitOutcome(uetr, Duration.ofSeconds(5))); } catch (java.util.concurrent.TimeoutException e) { return false; }
    }
    private interface Call { IpnClient.Reply run() throws Exception; }
    private static Result refusedOrFailed(Call call) {
        try { var r = call.run(); return new Result(null, r.status() >= 400, "HTTP " + r.status() + " " + abbreviate(r.body())); }
        catch (Exception e) { return new Result(null, true, "connection refused: " + e.getClass().getSimpleName()); }
    }
    private static IpnClient.Reply anonymous(IpnClient.Config c) throws Exception {
        var ca = KeyStore.getInstance("PKCS12"); ca.load(null, null);
        try (var in = Files.newInputStream(c.gatewayCa())) { ca.setCertificateEntry("ca", CertificateFactory.getInstance("X.509").generateCertificate(in)); }
        var tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); tm.init(ca);
        var tls = SSLContext.getInstance("TLSv1.3"); tls.init(null, tm.getTrustManagers(), null);
        var http = HttpClient.newBuilder().sslContext(tls).proxy(HttpClient.Builder.NO_PROXY).connectTimeout(Duration.ofSeconds(10)).build();
        URI uri = c.gateway().resolve("/v1/liquidity");
        var res = http.send(HttpRequest.newBuilder(uri).header("X-IPN-Operation", "ipn.liquidity").POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        return new IpnClient.Reply(null, "ipn.liquidity", res.statusCode(), res.body());
    }
    private static void record(String attack, Result r) { record(attack, r.refused(), r.evidence()); }
    private static void record(String attack, boolean refused, IpnClient.Reply r) { record(attack, refused, "HTTP " + r.status() + " " + abbreviate(r.body())); }
    private static void record(String attack, boolean refused, String evidence) {
        results.add(new Result(attack, refused, evidence));
        System.out.println((refused ? "REFUSED  " : "BREACH   ") + attack + "  [" + evidence + "]");
    }
    private static String abbreviate(String s) { s = s.replaceAll("\\s+", " "); return s.length() > 120 ? s.substring(0, 120) + "..." : s; }
}
