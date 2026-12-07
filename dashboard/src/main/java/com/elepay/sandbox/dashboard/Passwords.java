package com.elepay.sandbox.dashboard;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** PBKDF2-HMAC-SHA256 password hashes: pbkdf2-sha256$iterations$salt$hash (base64url). */
public final class Passwords {
    private Passwords() {}
    static final int ITERATIONS = 310_000;
    public static final int MIN_LENGTH = 12;

    public static String hash(char[] password) throws Exception {
        byte[] salt = new byte[16]; new SecureRandom().nextBytes(salt);
        var b = Base64.getUrlEncoder().withoutPadding();
        return "pbkdf2-sha256$" + ITERATIONS + "$" + b.encodeToString(salt) + "$" + b.encodeToString(derive(password, salt, ITERATIONS));
    }
    public static boolean verify(char[] password, String stored) throws Exception {
        String[] p = stored.split("\\$");
        if (p.length != 4 || !"pbkdf2-sha256".equals(p[0])) return false;
        var d = Base64.getUrlDecoder();
        return MessageDigest.isEqual(derive(password, d.decode(p[2]), Integer.parseInt(p[1])), d.decode(p[3]));
    }
    /** A fixed-cost check against nothing, so an unknown email takes as long as a wrong password. */
    public static void burn(char[] password) throws Exception { derive(password, new byte[16], ITERATIONS); }
    private static byte[] derive(char[] password, byte[] salt, int iterations) throws Exception {
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(new PBEKeySpec(password, salt, iterations, 256)).getEncoded();
    }
}
