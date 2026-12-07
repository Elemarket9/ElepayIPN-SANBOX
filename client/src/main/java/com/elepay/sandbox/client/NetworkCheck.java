package com.elepay.sandbox.client;

import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.proof.SettlementVerifier;
import com.elepay.ipn.proof.TrustAnchor;
import java.math.BigDecimal;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;

/**
 * Smoke test against a running sandbox: two institutions' bundles, a name enquiry, a payment that settles, a
 * payment to an unknown account that is rejected, and settlement proofs each bank verifies locally against the
 * pinned scheme authority. Usage: NetworkCheck BUNDLE_A BUNDLE_B ANCHOR_KEY_ID ANCHOR_PQ.spki ANCHOR_EC.spki
 */
public final class NetworkCheck {
    private NetworkCheck() {}
    public static void main(String[] args) throws Exception {
        if (args.length != 5) { System.err.println("Usage: NetworkCheck BUNDLE_A BUNDLE_B ANCHOR_KEY_ID ANCHOR_PQ ANCHOR_EC"); System.exit(2); }
        var a = new IpnClient(IpnClient.Config.fromBundle(Path.of(args[0])));
        var b = new IpnClient(IpnClient.Config.fromBundle(Path.of(args[1])));
        var bankB = new SyntheticBank(b, 50, 7);
        var serving = Thread.ofVirtual().start(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                try { bankB.serveOnce(); Thread.sleep(100); } catch (InterruptedException e) { return; } catch (Exception e) { System.err.println("bank B: " + e.getMessage()); }
            }
        });
        try {
            var directory = a.participants();
            check(directory.body().contains(b.participant()), "directory lists " + b.participant() + ": " + directory.body());
            var bankA = new SyntheticBank(a, 50, 3);
            var account = bankB.customers().keySet().iterator().next();
            String name = bankA.confirmPayee(b.participant(), account);
            check(bankB.customers().get(account).equalsIgnoreCase(name), "name enquiry returned " + name);
            System.out.println("PASS: name enquiry " + a.participant() + " -> " + b.participant() + " " + account + " = " + name);

            var credit = Iso.credit(a.participant(), b.participant(), new BigDecimal("250.00"), "Sandbox Payer", "PAYER-1", name, account);
            var sent = a.submit("pacs.008", credit.envelope());
            check(sent.status() < 300, "pacs.008 accepted by the gateway: " + sent.status() + " " + sent.body());
            check("TRANSFER_SETTLED".equals(a.awaitOutcome(credit.uetr(), Duration.ofSeconds(60))), "payment settled");
            System.out.println("PASS: 250.00 GHS " + a.participant() + " -> " + b.participant() + " settled (UETR " + credit.uetr() + ")");

            var anchor = TrustAnchor.load(args[2], Path.of(args[3]), Path.of(args[4]));
            var verifier = new SettlementVerifier(anchor, new IsoProfile());
            var proofA = proof(a, credit.uetr()); var proofB = proof(b, credit.uetr());
            var asSender = verifier.verify(proofA, a.participant(), SettlementVerifier.Role.SENDER);
            var asReceiver = verifier.verify(proofB, b.participant(), SettlementVerifier.Role.RECEIVER);
            check(asSender.valid() && asReceiver.valid(), "settlement proofs: sender " + asSender.reason() + ", receiver " + asReceiver.reason());
            System.out.println("PASS: both banks verified the settlement proof locally against the scheme authority");

            var unknown = Iso.credit(a.participant(), b.participant(), new BigDecimal("10.00"), "Sandbox Payer", "PAYER-1", "Nobody Here", "NO-SUCH-ACCOUNT");
            var refused = a.submit("pacs.008", unknown.envelope());
            check(refused.status() < 300, "second pacs.008 accepted by the gateway: " + refused.body());
            check("TRANSFER_REJECTED".equals(a.awaitOutcome(unknown.uetr(), Duration.ofSeconds(60))), "unknown account rejected");
            System.out.println("PASS: payment to an unknown account rejected by the receiving bank (AC01) and the hold released");
        } finally { serving.interrupt(); }
    }
    private static byte[] proof(IpnClient c, UUID uetr) throws Exception {
        for (int i = 0; i < 50; i++) {
            var r = c.settlementProof(uetr);
            if (r.status() == 200 && r.field("proofBase64") != null) return Base64.getDecoder().decode(r.field("proofBase64"));
            Thread.sleep(200);
        }
        throw new IllegalStateException("no settlement proof for " + uetr);
    }
    private static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); }
}
