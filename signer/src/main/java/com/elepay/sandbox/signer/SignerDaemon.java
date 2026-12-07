package com.elepay.sandbox.signer;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * SANDBOX ONLY. A separate process that holds test-only signing keys and signs on request over a Unix domain socket.
 *
 * It stands in for an HSM so the sandbox can run the engine's real production entry points: the gateway and the
 * finality signer reach it through {@link SandboxSignerProvider} with IPN_*_BACKEND=provider, exactly as they would
 * reach an HSM vendor's provider. The keys are software keys in this process's own volume, so this gives process and
 * file-permission separation, not hardware protection, and must never sign for a live network.
 *
 * Usage: SignerDaemon KEY_DIR SOCKET_PATH PIN_FILE ALIAS:ALGORITHM...   (ALGORITHM is ML-DSA-65 or EC)
 */
public final class SignerDaemon implements AutoCloseable {
    private record Entry(String algorithm, PrivateKey key, PublicKey publicKey) {}
    private final Map<String, Entry> keys;
    private final byte[] pinDigest;
    private final ServerSocketChannel server;
    private final Path socket;
    private final AtomicLong signatures = new AtomicLong();
    private volatile boolean open = true;

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("Usage: SignerDaemon KEY_DIR SOCKET_PATH PIN_FILE ALIAS:ML-DSA-65|EC ...");
            System.exit(2);
        }
        var aliases = new LinkedHashMap<String, String>();
        for (int i = 3; i < args.length; i++) {
            String[] p = args[i].split(":", 2);
            if (p.length != 2) throw new IllegalArgumentException("alias spec must be ALIAS:ALGORITHM");
            aliases.put(p[0], p[1]);
        }
        try (var daemon = start(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]), aliases)) {
            System.out.println("SANDBOX SIGNER (test-only keys) listening on " + args[1] + " for " + aliases.keySet());
            daemon.serve();
        }
    }

    public static SignerDaemon start(Path keyDir, Path socket, Path pinFile, Map<String, String> aliases) throws Exception {
        if (aliases.isEmpty()) throw new IllegalArgumentException("at least one key alias");
        Files.createDirectories(keyDir);
        Files.setPosixFilePermissions(keyDir, PosixFilePermissions.fromString("rwx------"));
        var keys = new LinkedHashMap<String, Entry>();
        for (var a : aliases.entrySet()) keys.put(valid(a.getKey()), load(keyDir, a.getKey(), a.getValue()));
        byte[] pin = privateFile(pinFile);
        try {
            if (pin.length < 16) throw new IllegalArgumentException("signer PIN must be at least 16 bytes");
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(pin);
            Files.deleteIfExists(socket);
            var server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
            server.bind(UnixDomainSocketAddress.of(socket));
            Files.setPosixFilePermissions(socket, PosixFilePermissions.fromString("rw-rw----"));
            return new SignerDaemon(keys, digest, server, socket);
        } finally { java.util.Arrays.fill(pin, (byte) 0); }
    }
    private SignerDaemon(Map<String, Entry> keys, byte[] pinDigest, ServerSocketChannel server, Path socket) {
        this.keys = Map.copyOf(keys); this.pinDigest = pinDigest; this.server = server; this.socket = socket;
    }

    public void serve() {
        while (open) {
            try {
                var client = server.accept();
                Thread.ofVirtual().name("signer-client").start(() -> handle(client));
            } catch (IOException e) { if (open) System.err.println("signer accept failed: " + e.getMessage()); }
        }
    }
    public long signatures() { return signatures.get(); }

    private void handle(SocketChannel client) {
        try (client;
             var in = new DataInputStream(new BufferedInputStream(Channels.newInputStream(client)));
             var out = new DataOutputStream(new BufferedOutputStream(Channels.newOutputStream(client)))) {
            while (true) {
                int magic;
                try { magic = in.readInt(); } catch (java.io.EOFException done) { return; }
                if (magic != Wire.MAGIC) return;
                byte op = in.readByte();
                byte[] pin = Wire.bytes(in, Wire.MAX_PIN);
                boolean allowed = MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(pin), pinDigest);
                java.util.Arrays.fill(pin, (byte) 0);
                try {
                    if (!allowed) throw new SecurityException("wrong signer PIN");
                    if (op == Wire.LIST) {
                        out.writeByte(Wire.OK); out.writeInt(keys.size());
                        for (var e : keys.entrySet()) { Wire.text(out, e.getKey()); Wire.text(out, e.getValue().algorithm()); Wire.bytes(out, e.getValue().publicKey().getEncoded()); }
                    } else if (op == Wire.SIGN) {
                        String alias = Wire.text(in), algorithm = Wire.text(in);
                        byte[] data = Wire.bytes(in, Wire.MAX_DATA);
                        var entry = keys.get(alias);
                        if (entry == null) throw new IllegalArgumentException("unknown key alias");
                        String allowedAlgorithm = "ML-DSA-65".equals(entry.algorithm()) ? "ML-DSA-65" : "SHA256withECDSA";
                        if (!allowedAlgorithm.equals(algorithm)) throw new IllegalArgumentException("algorithm does not match the key");
                        var s = Signature.getInstance(algorithm); s.initSign(entry.key()); s.update(data);
                        byte[] signature = s.sign();
                        signatures.incrementAndGet();
                        out.writeByte(Wire.OK); Wire.bytes(out, signature);
                    } else throw new IllegalArgumentException("unknown operation");
                } catch (RuntimeException | GeneralSecurityException refused) {
                    out.writeByte(Wire.ERROR); Wire.text(out, refused instanceof SecurityException ? "denied" : "refused");
                    out.flush();
                    if (!allowed) return;   // no second guess on the same connection
                    continue;
                }
                out.flush();
            }
        } catch (IOException | GeneralSecurityException e) { /* client went away or sent garbage */ }
    }

    private static Entry load(Path dir, String alias, String algorithm) throws Exception {
        Path pk8 = dir.resolve(alias + ".pk8"), spki = dir.resolve(alias + ".spki");
        String keyAlgorithm = switch (algorithm) {
            case "ML-DSA-65" -> "ML-DSA";
            case "EC" -> "EC";
            default -> throw new IllegalArgumentException("algorithm must be ML-DSA-65 or EC");
        };
        if (!Files.exists(pk8, LinkOption.NOFOLLOW_LINKS)) {
            KeyPair pair;
            if ("EC".equals(algorithm)) { var g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); pair = g.generateKeyPair(); }
            else pair = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
            Files.write(pk8, pair.getPrivate().getEncoded());
            Files.setPosixFilePermissions(pk8, PosixFilePermissions.fromString("rw-------"));
            Files.write(spki, pair.getPublic().getEncoded());
        }
        byte[] raw = privateFile(pk8);
        try {
            var f = KeyFactory.getInstance(keyAlgorithm);
            return new Entry(algorithm, f.generatePrivate(new PKCS8EncodedKeySpec(raw)), f.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(spki))));
        } finally { java.util.Arrays.fill(raw, (byte) 0); }
    }
    private static byte[] privateFile(Path file) throws IOException {
        if (Files.isSymbolicLink(file)) throw new IOException(file + " must not be a symbolic link");
        var perms = Files.getPosixFilePermissions(file, LinkOption.NOFOLLOW_LINKS);
        if (!PosixFilePermissions.toString(perms).matches("r[w-]-------")) throw new IOException(file + " must be readable by its owner only");
        return Files.readAllBytes(file);
    }
    private static String valid(String alias) {
        if (!alias.matches("[A-Za-z0-9._-]{1,64}")) throw new IllegalArgumentException("invalid alias");
        return alias;
    }
    @Override public void close() throws IOException { open = false; server.close(); Files.deleteIfExists(socket); }
}
