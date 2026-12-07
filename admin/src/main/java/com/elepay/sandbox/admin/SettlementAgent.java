package com.elepay.sandbox.admin;

import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.proof.FundingInstruction;
import com.elepay.ipn.proof.KeyAttestation;
import com.elepay.ipn.proof.SettlementStatement;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * SANDBOX ONLY. A stand-in settlement agent that issues synthetic funding. It is the only thing that can create
 * sandbox liquidity, and only up to the GH₵5 billion ceiling the database enforces. Runs outside the IPN operator's
 * environment; its keys are attested to the engine's fixed SETTLEMENT-AGENT identity by the sandbox scheme authority.
 *
 * <pre>
 * keygen AGENT_DIR
 * attest AUTHORITY_DIR AUTHORITY_KEY_ID AGENT_DIR AGENT_KEY_ID DAYS     (run by the scheme authority) prints the attestation
 * fund AGENT_DIR AGENT_KEY_ID ATTESTATION_FILE PARTICIPANT FUND|DEFUND AMOUNT    prints one signed instruction line
 * statement AGENT_DIR AGENT_KEY_ID ATTESTATION_FILE ACCOUNT BALANCE AS_OF        prints one signed statement line
 * </pre>
 * Runs with IPN_ENV=production and IPN_NETWORK_ID=elepay-ipn-sandbox-v1 so every signature is bound to the sandbox network.
 */
public final class SettlementAgent {
    private SettlementAgent() {}
    public static void main(String[] args) throws Exception {
        if (!RuntimeMode.isProduction() || !SandboxAdmin.NETWORK.equals(System.getenv("IPN_NETWORK_ID")))
            throw new IllegalStateException("run with IPN_ENV=production and IPN_NETWORK_ID=" + SandboxAdmin.NETWORK);
        String cmd = args.length == 0 ? "" : args[0];
        switch (cmd) {
            case "keygen" -> { need(args, 2); keygen(Path.of(args[1]), "agent"); System.out.println("settlement agent keys written; have the scheme authority attest agent-pq.spki and agent-ec.spki"); }
            case "attest" -> {
                need(args, 6);
                Path auth = Path.of(args[1]), agent = Path.of(args[3]);
                Instant from = Instant.now().minusSeconds(60);
                System.out.println(KeyAttestation.issue(FundingInstruction.AGENT, args[4], pub(agent.resolve("agent-pq.spki"), "ML-DSA"), pub(agent.resolve("agent-ec.spki"), "EC"),
                    from, from.plus(Duration.ofDays(Integer.parseInt(args[5]))), args[2], priv(auth.resolve("authority-pq.pk8"), "ML-DSA"), priv(auth.resolve("authority-ec.pk8"), "EC")).encode());
            }
            case "fund" -> {
                need(args, 7);
                Path dir = Path.of(args[1]);
                System.out.println(FundingInstruction.issue(UUID.randomUUID(), args[4], args[5], new BigDecimal(args[6]), args[2],
                    pub(dir.resolve("agent-pq.spki"), "ML-DSA"), pub(dir.resolve("agent-ec.spki"), "EC"), Files.readString(Path.of(args[3])).strip(),
                    priv(dir.resolve("agent-pq.pk8"), "ML-DSA"), priv(dir.resolve("agent-ec.pk8"), "EC")).encode());
            }
            case "statement" -> {
                need(args, 7);
                Path dir = Path.of(args[1]);
                System.out.println(SettlementStatement.issue(UUID.randomUUID(), args[4], new BigDecimal(args[5]), Instant.parse(args[6]), args[2],
                    pub(dir.resolve("agent-pq.spki"), "ML-DSA"), pub(dir.resolve("agent-ec.spki"), "EC"), Files.readString(Path.of(args[3])).strip(),
                    priv(dir.resolve("agent-pq.pk8"), "ML-DSA"), priv(dir.resolve("agent-ec.pk8"), "EC")).encode());
            }
            default -> { System.err.println("Usage: keygen | attest | fund | statement (see class documentation)"); System.exit(2); }
        }
    }
    static void keygen(Path dir, String prefix) throws Exception {
        Files.createDirectories(dir);
        var pq = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        var g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); var ec = g.generateKeyPair();
        for (var e : new Object[][]{{"pq", pq}, {"ec", ec}}) {
            var pair = (java.security.KeyPair) e[1]; Path secret = dir.resolve(prefix + "-" + e[0] + ".pk8");
            if (Files.exists(secret)) throw new IllegalStateException(secret + " exists; refusing to overwrite a key");
            Files.write(secret, pair.getPrivate().getEncoded());
            Files.setPosixFilePermissions(secret, PosixFilePermissions.fromString("rw-------"));
            Files.write(dir.resolve(prefix + "-" + e[0] + ".spki"), pair.getPublic().getEncoded());
        }
    }
    static PublicKey pub(Path spki, String algorithm) throws Exception { return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(Files.readAllBytes(spki))); }
    static PrivateKey priv(Path pk8, String algorithm) throws Exception {
        if (!PosixFilePermissions.toString(Files.getPosixFilePermissions(pk8)).matches("r[w-]-------")) throw new IllegalStateException(pk8 + " must be owner-only");
        return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(pk8)));
    }
    private static void need(String[] args, int n) { if (args.length != n) throw new IllegalArgumentException("expected " + (n - 1) + " arguments for " + args[0]); }
}
