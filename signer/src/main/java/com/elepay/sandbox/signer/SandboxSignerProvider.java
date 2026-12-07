package com.elepay.sandbox.signer;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyStoreSpi;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.cert.Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * SANDBOX ONLY. JCA provider "ElepaySandboxSigner" that forwards signing to {@link SignerDaemon}. Callers only ever
 * hold non-exportable key handles, as with an HSM vendor's provider, so the engine's production "provider" backend
 * accepts it. Register it in the JVM security configuration with the socket path as its argument:
 * {@code security.provider.N=com.elepay.sandbox.signer.SandboxSignerProvider /run/ipn-signer/signer.sock}
 */
public final class SandboxSignerProvider extends Provider {
    private static final long serialVersionUID = 1L;
    public static final String NAME = "ElepaySandboxSigner";
    private final transient Path socket;

    public SandboxSignerProvider() { this(Path.of(System.getProperty("elepay.sandbox.signer.socket", "/run/ipn-signer/signer.sock"))); }
    public SandboxSignerProvider(Path socket) {
        super(NAME, "1", "SANDBOX ONLY: test-only keys held by a separate signer process");
        this.socket = socket;
        putService(new Service(this, "KeyStore", "SandboxSigner", Store.class.getName(), null, null) {
            @Override public Object newInstance(Object parameter) { return new Store(socket); }
        });
        for (String algorithm : new String[]{"ML-DSA-65", "SHA256withECDSA"})
            putService(new Service(this, "Signature", algorithm, Sign.class.getName(), null, null) {
                @Override public Object newInstance(Object parameter) { return new Sign(algorithm); }
            });
    }
    @Override public Provider configure(String configArg) { return new SandboxSignerProvider(Path.of(configArg)); }
    @Override public boolean isConfigured() { return true; }

    /** A reference to a key inside the signer; it carries no key material. */
    public static final class Handle implements PrivateKey {
        private static final long serialVersionUID = 1L;
        private final transient Path socket; private final String alias, keyAlgorithm; private final transient byte[] pin;
        Handle(Path socket, String alias, String keyAlgorithm, byte[] pin) { this.socket = socket; this.alias = alias; this.keyAlgorithm = keyAlgorithm; this.pin = pin; }
        Path socket() { return socket; }
        String alias() { return alias; }
        byte[] pin() { return pin; }
        @Override public String getAlgorithm() { return keyAlgorithm; }
        @Override public String getFormat() { return null; }
        @Override public byte[] getEncoded() { return null; }
        @Override public String toString() { return "sandbox signer key " + alias; }
    }
    /** Carries only the public key; enough for the engine's signing self-test. */
    static final class PublicCertificate extends Certificate {
        private static final long serialVersionUID = 1L;
        private final transient PublicKey key;
        PublicCertificate(PublicKey key) { super("X.509"); this.key = key; }
        @Override public byte[] getEncoded() { return key.getEncoded(); }
        @Override public void verify(PublicKey k) { throw new UnsupportedOperationException("sandbox certificate"); }
        @Override public void verify(PublicKey k, String p) { throw new UnsupportedOperationException("sandbox certificate"); }
        @Override public String toString() { return "sandbox signer public key"; }
        @Override public PublicKey getPublicKey() { return key; }
    }

    private interface Payload { void write(DataOutputStream out) throws IOException; }
    private interface Reader<T> { T read(DataInputStream in) throws IOException; }
    static <T> T request(Path socket, byte op, byte[] pin, Payload payload, Reader<T> reader) throws IOException {
        try (var channel = SocketChannel.open(StandardProtocolFamily.UNIX)) {
            channel.connect(UnixDomainSocketAddress.of(socket));
            var out = new DataOutputStream(new BufferedOutputStream(Channels.newOutputStream(channel)));
            var in = new DataInputStream(new BufferedInputStream(Channels.newInputStream(channel)));
            out.writeInt(Wire.MAGIC); out.writeByte(op); Wire.bytes(out, pin); payload.write(out); out.flush();
            if (in.readByte() != Wire.OK) throw new IOException("sandbox signer " + Wire.text(in));
            return reader.read(in);
        }
    }

    public static final class Store extends KeyStoreSpi {
        private final Path socket;
        private final Map<String, String> algorithms = new LinkedHashMap<>();
        private final Map<String, PublicKey> publicKeys = new LinkedHashMap<>();
        private byte[] pin = new byte[0];
        Store(Path socket) { this.socket = socket; }
        @Override public void engineLoad(InputStream stream, char[] password) throws IOException {
            if (password == null) throw new IOException("signer PIN required");
            pin = new String(password).getBytes(StandardCharsets.UTF_8);
            request(socket, Wire.LIST, pin, out -> {}, in -> {
                int n = in.readInt();
                if (n < 0 || n > 64) throw new IOException("bad key list");
                for (int i = 0; i < n; i++) {
                    String alias = Wire.text(in), algorithm = Wire.text(in);
                    byte[] spki = Wire.bytes(in, 8192);
                    try {
                        publicKeys.put(alias, KeyFactory.getInstance("ML-DSA-65".equals(algorithm) ? "ML-DSA" : "EC").generatePublic(new X509EncodedKeySpec(spki)));
                    } catch (java.security.GeneralSecurityException e) { throw new IOException("bad public key", e); }
                    algorithms.put(alias, algorithm);
                }
                return null;
            });
        }
        @Override public Key engineGetKey(String alias, char[] password) {
            String algorithm = algorithms.get(alias);
            return algorithm == null ? null : new Handle(socket, alias, "ML-DSA-65".equals(algorithm) ? "ML-DSA" : "EC", pin.clone());
        }
        @Override public Certificate engineGetCertificate(String alias) {
            var key = publicKeys.get(alias); return key == null ? null : new PublicCertificate(key);
        }
        @Override public Certificate[] engineGetCertificateChain(String alias) { var c = engineGetCertificate(alias); return c == null ? null : new Certificate[]{c}; }
        @Override public Date engineGetCreationDate(String alias) { return null; }
        @Override public void engineSetKeyEntry(String a, Key k, char[] p, Certificate[] c) { throw new UnsupportedOperationException("keys never enter the signer from outside"); }
        @Override public void engineSetKeyEntry(String a, byte[] k, Certificate[] c) { throw new UnsupportedOperationException("keys never enter the signer from outside"); }
        @Override public void engineSetCertificateEntry(String a, Certificate c) { throw new UnsupportedOperationException(); }
        @Override public void engineDeleteEntry(String a) { throw new UnsupportedOperationException(); }
        @Override public Enumeration<String> engineAliases() { return Collections.enumeration(algorithms.keySet()); }
        @Override public boolean engineContainsAlias(String a) { return algorithms.containsKey(a); }
        @Override public int engineSize() { return algorithms.size(); }
        @Override public boolean engineIsKeyEntry(String a) { return algorithms.containsKey(a); }
        @Override public boolean engineIsCertificateEntry(String a) { return false; }
        @Override public String engineGetCertificateAlias(Certificate c) { return null; }
        @Override public void engineStore(OutputStream s, char[] p) { throw new UnsupportedOperationException("nothing to export"); }
    }

    public static final class Sign extends SignatureSpi {
        private final String algorithm;
        private Handle key;
        private final ByteArrayOutputStream data = new ByteArrayOutputStream();
        Sign(String algorithm) { this.algorithm = algorithm; }
        @Override protected void engineInitSign(PrivateKey k) throws InvalidKeyException {
            if (!(k instanceof Handle h)) throw new InvalidKeyException("sandbox signer handle required");
            key = h; data.reset();
        }
        @Override protected void engineInitVerify(PublicKey k) throws InvalidKeyException { throw new InvalidKeyException("verify with the JDK's own provider"); }
        @Override protected void engineUpdate(byte b) throws SignatureException { guard(1); data.write(b); }
        @Override protected void engineUpdate(byte[] b, int off, int len) throws SignatureException { guard(len); data.write(b, off, len); }
        private void guard(int more) throws SignatureException {
            if (key == null) throw new SignatureException("not initialised for signing");
            if (data.size() + (long) more > Wire.MAX_DATA) throw new SignatureException("message too large for the signer");
        }
        @Override protected byte[] engineSign() throws SignatureException {
            if (key == null) throw new SignatureException("not initialised for signing");
            byte[] message = data.toByteArray(); data.reset();
            try {
                return request(key.socket(), Wire.SIGN, key.pin(), out -> { Wire.text(out, key.alias()); Wire.text(out, algorithm); Wire.bytes(out, message); },
                    in -> Wire.bytes(in, 16384));
            } catch (IOException e) { throw new SignatureException("sandbox signer unavailable or refused", e); }
        }
        @Override protected boolean engineVerify(byte[] s) throws SignatureException { throw new SignatureException("verify with the JDK's own provider"); }
        @Override @Deprecated protected void engineSetParameter(String k, Object v) { throw new UnsupportedOperationException(); }
        @Override @Deprecated protected Object engineGetParameter(String k) { return null; }
    }
}
