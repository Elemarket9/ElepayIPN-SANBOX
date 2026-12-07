package com.elepay.sandbox.signer;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

/**
 * The signer's local wire format, over a Unix domain socket. Every request starts with {@link #MAGIC}, the operation
 * and the shared PIN; every field has a hard size limit so a caller cannot make the signer allocate without bound.
 */
final class Wire {
    private Wire() {}
    static final int MAGIC = 0x49504E53;          // "IPNS"
    static final byte LIST = 1, SIGN = 2;
    static final byte OK = 0, ERROR = 1;
    static final int MAX_DATA = 1 << 20;           // ISO 20022 messages and response bodies are far smaller
    static final int MAX_TEXT = 128;
    static final int MAX_PIN = 256;

    static byte[] bytes(DataInputStream in, int max) throws IOException {
        int n = in.readInt();
        if (n < 0 || n > max) throw new IOException("field too large");
        return in.readNBytes(n);
    }
    static void bytes(DataOutputStream out, byte[] b) throws IOException { out.writeInt(b.length); out.write(b); }
    static String text(DataInputStream in) throws IOException {
        var s = new String(bytes(in, MAX_TEXT), java.nio.charset.StandardCharsets.UTF_8);
        if (!s.matches("[A-Za-z0-9._-]{1,64}")) throw new IOException("invalid name");
        return s;
    }
    static void text(DataOutputStream out, String s) throws IOException { bytes(out, s.getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
}
