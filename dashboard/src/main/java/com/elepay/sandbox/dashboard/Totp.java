package com.elepay.sandbox.dashboard;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** RFC 6238 time-based one-time codes (SHA-1, 30 seconds, 6 digits), as authenticator apps implement them. */
public final class Totp {
    private Totp() {}
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    public static final int STEP_SECONDS = 30;

    /** 20 random bytes, base32 (32 characters), for an authenticator app. */
    public static String newSecret() {
        byte[] b = new byte[20]; new SecureRandom().nextBytes(b); return base32(b);
    }
    public static String code(String secret, long step) throws Exception {
        var mac = Mac.getInstance("HmacSHA1"); mac.init(new SecretKeySpec(unbase32(secret), "HmacSHA1"));
        byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
        int o = h[h.length - 1] & 0x0f;
        int v = ((h[o] & 0x7f) << 24) | ((h[o + 1] & 0xff) << 16) | ((h[o + 2] & 0xff) << 8) | (h[o + 3] & 0xff);
        return String.format("%06d", v % 1_000_000);
    }
    /** The matching time step within one step of now, or -1. The caller must refuse a step already used. */
    public static long verify(String secret, String code, long epochSeconds) throws Exception {
        if (code == null || !code.matches("[0-9]{6}")) return -1;
        long now = epochSeconds / STEP_SECONDS;
        for (long s = now - 1; s <= now + 1; s++)
            if (java.security.MessageDigest.isEqual(code(secret, s).getBytes(), code.getBytes())) return s;
        return -1;
    }
    public static String uri(String issuer, String account, String secret) {
        var enc = (java.util.function.UnaryOperator<String>) s -> java.net.URLEncoder.encode(s, java.nio.charset.StandardCharsets.UTF_8).replace("+", "%20");
        return "otpauth://totp/" + enc.apply(issuer) + ":" + enc.apply(account) + "?secret=" + secret + "&issuer=" + enc.apply(issuer) + "&algorithm=SHA1&digits=6&period=30";
    }
    static String base32(byte[] data) {
        var out = new StringBuilder(); int buffer = 0, bits = 0;
        for (byte b : data) { buffer = (buffer << 8) | (b & 0xff); bits += 8; while (bits >= 5) { out.append(ALPHABET.charAt((buffer >> (bits - 5)) & 31)); bits -= 5; } }
        if (bits > 0) out.append(ALPHABET.charAt((buffer << (5 - bits)) & 31));
        return out.toString();
    }
    static byte[] unbase32(String s) {
        var out = new java.io.ByteArrayOutputStream(); int buffer = 0, bits = 0;
        for (char c : s.toCharArray()) {
            int v = ALPHABET.indexOf(c); if (v < 0) throw new IllegalArgumentException("base32");
            buffer = (buffer << 5) | v; bits += 5;
            if (bits >= 8) { out.write((buffer >> (bits - 8)) & 0xff); bits -= 8; }
        }
        return out.toByteArray();
    }
}
