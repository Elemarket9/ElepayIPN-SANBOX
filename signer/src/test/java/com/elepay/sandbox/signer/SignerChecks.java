package com.elepay.sandbox.signer;

import com.elepay.ipn.kernel.ResponseSigningBackend;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.Security;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.LinkedHashMap;

/** The sandbox signer behind the engine's production "provider" backend. Run: java -cp ... SignerChecks */
public final class SignerChecks {
    private SignerChecks() {}
    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("ipn-signer");
        Path keys = dir.resolve("keys"), socket = dir.resolve("signer.sock"), pinFile = dir.resolve("pin");
        Files.writeString(pinFile, "sandbox-test-pin-0123456789");
        Files.setPosixFilePermissions(pinFile, PosixFilePermissions.fromString("rw-------"));
        var aliases = new LinkedHashMap<String, String>(); aliases.put("response-pq", "ML-DSA-65"); aliases.put("response-ec", "EC");
        byte[] firstPublic;
        try (var daemon = SignerDaemon.start(keys, socket, pinFile, aliases)) {
            Thread.ofVirtual().start(daemon::serve);
            Security.addProvider(new SandboxSignerProvider(socket));

            // The engine's own production backend loads it, runs its signing self-test and signs.
            var backend = ResponseSigningBackend.provider(SandboxSignerProvider.NAME, "SandboxSigner", "sandbox-test-pin-0123456789".toCharArray(), "response-pq", "response-ec");
            check(backend.tokenBacked(), "engine treats the signer as a device-held key");
            byte[] message = "pacs.002 sandbox response".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            firstPublic = Files.readAllBytes(keys.resolve("response-pq.spki"));
            var verify = Signature.getInstance("ML-DSA-65");
            verify.initVerify(KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(firstPublic)));
            verify.update(message);
            check(verify.verify(backend.signPq(message)), "ML-DSA-65 signature from the signer verifies");
            check("rw-------".equals(PosixFilePermissions.toString(Files.getPosixFilePermissions(keys.resolve("response-pq.pk8")))), "private key file is owner-only");
            check("rw-rw----".equals(PosixFilePermissions.toString(Files.getPosixFilePermissions(socket))), "socket is not world-accessible");

            // Handles never carry key material.
            var store = KeyStore.getInstance("SandboxSigner", SandboxSignerProvider.NAME);
            store.load(null, "sandbox-test-pin-0123456789".toCharArray());
            check(store.getKey("response-pq", null).getEncoded() == null, "handle exports nothing");
            try { store.setKeyEntry("x", store.getKey("response-ec", null), null, store.getCertificateChain("response-ec")); throw new AssertionError("key imported"); }
            catch (UnsupportedOperationException expected) { /* keys never enter from outside */ }

            // Wrong PIN, wrong algorithm for a key, unknown alias.
            try { ResponseSigningBackend.provider(SandboxSignerProvider.NAME, "SandboxSigner", "wrong-pin-wrong-pin-wrong".toCharArray(), "response-pq", "response-ec"); throw new AssertionError("wrong PIN accepted"); }
            catch (java.io.IOException | java.security.GeneralSecurityException expected) { /* refused */ }
            var mismatch = Signature.getInstance("ML-DSA-65", SandboxSignerProvider.NAME);
            mismatch.initSign((java.security.PrivateKey) store.getKey("response-ec", null)); mismatch.update(message);
            try { mismatch.sign(); throw new AssertionError("EC key signed ML-DSA"); } catch (java.security.SignatureException expected) { /* refused */ }
            check(store.getKey("nope", null) == null, "unknown alias has no handle");
            check(daemon.signatures() >= 3, "signer counted its signatures");
        }
        check(!Files.exists(socket), "socket removed on shutdown");
        // Restart keeps the same keys; a loosened PIN file is refused.
        try (var again = SignerDaemon.start(keys, socket, pinFile, aliases)) {
            check(again.signatures() == 0, "fresh process");
            check(java.util.Arrays.equals(firstPublic, Files.readAllBytes(keys.resolve("response-pq.spki"))), "keys persist across restarts");
        }
        Files.setPosixFilePermissions(pinFile, PosixFilePermissions.fromString("rw-r--r--"));
        try { SignerDaemon.start(keys, socket, pinFile, aliases).close(); throw new AssertionError("world-readable PIN accepted"); }
        catch (java.io.IOException expected) { /* refused */ }
        System.out.println("PASS: sandbox signer keeps keys in its own process and satisfies the engine's production provider backend");
    }
    private static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); }
}
