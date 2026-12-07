import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

/**
 * Institution side, run on the institution's own machine: generates the hybrid message-signing pair
 * (ML-DSA-65 + ECDSA P-256). Private keys stay here (owner-only .pk8); send only the .spki files to the operator.
 * Usage: java kit/ParticipantKeygen.java OUTPUT_DIR [PREFIX]      (PREFIX defaults to "message")
 */
public final class ParticipantKeygen {
    public static void main(String[] args) throws Exception {
        if (args.length < 1 || args.length > 2) { System.err.println("Usage: java kit/ParticipantKeygen.java OUTPUT_DIR [PREFIX]"); System.exit(2); }
        Path dir = Path.of(args[0]); String prefix = args.length == 2 ? args[1] : "message";
        if (!prefix.matches("[a-z][a-z0-9-]{0,31}")) throw new IllegalArgumentException("prefix");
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
        System.out.println("Wrote " + prefix + "-pq/ec .pk8 (keep private) and .spki (send to the sandbox operator) in " + dir);
    }
}
