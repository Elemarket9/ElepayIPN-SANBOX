package com.elepay.sandbox.admin;

import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.kernel.SecretFiles;
import com.elepay.ipn.proof.KeyAttestation;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Properties;
import java.util.UUID;

/**
 * SANDBOX ONLY. Invitation-based onboarding of synthetic institutions onto the sandbox network.
 *
 * <pre>
 * invite PARTICIPANT "LEGAL NAME" TYPE EMAIL DAYS          prints a one-time token (stored only as SHA-256)
 * register TOKEN CLIENT_CERT.pem MESSAGE_PQ.spki MESSAGE_EC.spki KEY_ID RESPONSE_KEY_DIR OUTPUT_DIR
 *                                                         onboard with public material the institution generated
 * revoke-invite PARTICIPANT REASON                          withdraw an unused invitation
 * revoke PARTICIPANT REASON                                 disable gateway, revoke credentials and response keys
 * list                                                      institutions and open invitations
 * revoked                                                   revoked institutions, one per line (used by runtime/start.sh)
 * dashboard-invite PARTICIPANT EMAIL [DAYS]               prints a one-time dashboard sign-up link (SANDBOX_DASHBOARD_URL)
 * quickstart PARTICIPANT "LEGAL NAME" TYPE GATEWAY_URL BUNDLE_DIR
 *                                                         sandbox shortcut: generate everything for the institution
 *                                                         and hand back a ready-to-use bundle (see docs/QUICKSTART.md)
 * </pre>
 *
 * Institutions generate their own keys ({@code kit/}); only public keys and a CA-signed client certificate reach
 * the operator. Environment: SANDBOX_DB_URL (TLS verify-full outside CI), SANDBOX_OWNER_DB_USER and
 * SANDBOX_OWNER_DB_PASSWORD_FILE; SANDBOX_EMERGENCY_DB_USER and SANDBOX_EMERGENCY_DB_PASSWORD_FILE for revoke;
 * SANDBOX_CLIENT_CA (PEM) for register; SANDBOX_AUTHORITY_DIR and SANDBOX_AUTHORITY_KEY_ID (the sandbox's own
 * test-only scheme authority) for register; IPN_ENV=production and IPN_NETWORK_ID=elepay-ipn-sandbox-v1 so every
 * attestation is bound to the sandbox network.
 */
public final class SandboxAdmin {
    static final String NETWORK = "elepay-ipn-sandbox-v1";
    /** Sandbox: message keys and attestations last a year. The engine caps gateway response keys at 90 days. */
    static final Duration KEY_LIFETIME = Duration.ofDays(365), RESPONSE_KEY_LIFETIME = Duration.ofDays(90);
    private SandboxAdmin() {}

    public static void main(String[] args) throws Exception {
        if (!RuntimeMode.isProduction() || !NETWORK.equals(System.getenv("IPN_NETWORK_ID")))
            throw new IllegalStateException("run with IPN_ENV=production and IPN_NETWORK_ID=" + NETWORK + " so attestations bind to the sandbox network");
        String cmd = args.length == 0 ? "" : args[0];
        switch (cmd) {
            case "invite" -> { need(args, 6); System.out.println(invite(owner(), args[1], args[2], args[3], args[4], Integer.parseInt(args[5]))); }
            case "register" -> { need(args, 8); System.out.println(register(owner(), args[1], Path.of(args[2]), Path.of(args[3]), Path.of(args[4]), args[5], Path.of(args[6]), Path.of(args[7]))); }
            case "revoke-invite" -> { need(args, 3); revokeInvite(owner(), args[1], args[2]); System.out.println("invitation withdrawn"); }
            case "revoke" -> { need(args, 3); revoke(owner(), emergency(), args[1], args[2]); System.out.println("access revoked for " + args[1]); }
            case "list" -> list(owner());
            case "revoked" -> {
                try (var c = owner(); var st = c.createStatement();
                     var r = st.executeQuery("SELECT participant FROM sandbox.institutions WHERE access_revoked_at IS NOT NULL ORDER BY 1")) {
                    while (r.next()) System.out.println(r.getString(1));
                }
            }
            case "dashboard-invite" -> {
                if (args.length != 3 && args.length != 4) throw new IllegalArgumentException("dashboard-invite PARTICIPANT EMAIL [DAYS]");
                System.out.println(dashboardInvite(owner(), args[1], args[2], args.length == 4 ? Integer.parseInt(args[3]) : 7));
            }
            case "quickstart" -> { need(args, 6); System.out.println(quickstart(args[1], args[2], args[3], java.net.URI.create(args[4]), Path.of(args[5]))); }
            default -> { System.err.println("Usage: invite | register | revoke-invite | revoke | list (see class documentation)"); System.exit(2); }
        }
    }

    // ---------------------------------------------------------------- invitations

    /** Returns the token, shown once. */
    public static String invite(Connection owner, String participant, String legalName, String type, String email, int days) throws Exception {
        if (days < 1 || days > 30) throw new IllegalArgumentException("invitation lifetime must be 1 to 30 days");
        byte[] raw = new byte[32]; new SecureRandom().nextBytes(raw);
        String token = "sbxinv_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        try (owner) {
            owner.setAutoCommit(false);
            if (exists(owner, "SELECT 1 FROM public.participants WHERE id=?", participant)) throw new IllegalArgumentException("participant already exists");
            try (var p = owner.prepareStatement("INSERT INTO sandbox.invitations(id,participant,legal_name,institution_type,contact_email,token_sha256,expires_at) VALUES(?,?,?,?,?,?,clock_timestamp()+?*interval '1 day')")) {
                p.setObject(1, UUID.randomUUID()); p.setString(2, participant); p.setString(3, legalName); p.setString(4, type);
                p.setString(5, email); p.setBytes(6, sha256(token.getBytes(StandardCharsets.US_ASCII))); p.setInt(7, days); p.executeUpdate();
            }
            event(owner, "INVITE", participant, "invited " + legalName + " (" + type + ") for " + days + " days");
            owner.commit();
        }
        return token;
    }
    public static void revokeInvite(Connection owner, String participant, String reason) throws SQLException {
        try (owner) {
            owner.setAutoCommit(false);
            try (var p = owner.prepareStatement("UPDATE sandbox.invitations SET revoked_at=clock_timestamp() WHERE participant=? AND used_at IS NULL AND revoked_at IS NULL")) {
                p.setString(1, participant); if (p.executeUpdate() != 1) throw new SQLException("no open invitation", "02000");
            }
            event(owner, "INVITE_REVOKED", participant, reason);
            owner.commit();
        }
    }

    /** One-time dashboard sign-up link for a person at an onboarded institution; only the token's SHA-256 is stored. */
    public static String dashboardInvite(Connection owner, String participant, String email, int days) throws Exception {
        if (days < 1 || days > 30) throw new IllegalArgumentException("invitation lifetime must be 1 to 30 days");
        byte[] raw = new byte[32]; new SecureRandom().nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        try (owner; var p = owner.prepareStatement("INSERT INTO sandbox.dashboard_invites(id,participant,email,token_sha256,expires_at) VALUES(?,?,lower(?),?,clock_timestamp()+?*interval '1 day')")) {
            p.setObject(1, UUID.randomUUID()); p.setString(2, participant); p.setString(3, email); p.setBytes(4, sha256(token.getBytes(StandardCharsets.US_ASCII))); p.setInt(5, days);
            p.executeUpdate();
        }
        return required("SANDBOX_DASHBOARD_URL") + "/accept?t=" + token;
    }

    // ---------------------------------------------------------------- registration

    public record Registration(String participant, String gatewayLogin, Path gatewayPasswordFile, String certificateFingerprint, String keyId) {
        @Override public String toString() {
            return "registered " + participant + "\n  gateway login: " + gatewayLogin + "\n  gateway password file: " + gatewayPasswordFile
                + "\n  client certificate: " + certificateFingerprint + "\n  message key: " + keyId;
        }
    }

    public static Registration register(Connection owner, String token, Path clientCertPem, Path messagePq, Path messageEc, String keyId,
                                        Path responseKeyDir, Path outputDir) throws Exception {
        X509Certificate ca = certificate(Path.of(required("SANDBOX_CLIENT_CA")));
        X509Certificate client = certificate(clientCertPem);
        client.checkValidity();
        client.verify(ca.getPublicKey());                     // only the sandbox CA's certificates are accepted
        if (client.getBasicConstraints() != -1) throw new IllegalArgumentException("client certificate must not be a CA");
        String fingerprint = HexFormat.of().formatHex(sha256(client.getEncoded()));
        PublicKey pq = publicKey(messagePq, "ML-DSA"), ec = publicKey(messageEc, "EC");
        PublicKey responsePq = publicKey(responseKeyDir.resolve("response-pq.spki"), "ML-DSA"), responseEc = publicKey(responseKeyDir.resolve("response-ec.spki"), "EC");
        if (!keyId.matches("[A-Za-z0-9_-]{1,64}")) throw new IllegalArgumentException("key id");
        Path authority = Path.of(required("SANDBOX_AUTHORITY_DIR"));
        PrivateKey authorityPq = privateKey(authority.resolve("authority-pq.pk8"), "ML-DSA"), authorityEc = privateKey(authority.resolve("authority-ec.pk8"), "EC");

        byte[] pw = new byte[24]; new SecureRandom().nextBytes(pw);
        String password = Base64.getUrlEncoder().withoutPadding().encodeToString(pw);
        Instant from = Instant.now().minusSeconds(60), until = from.plus(KEY_LIFETIME), responseUntil = from.plus(RESPONSE_KEY_LIFETIME);
        try (owner) {
            owner.setAutoCommit(false);
            try {
                String participant, legalName, type, email; UUID invitation;
                try (var p = owner.prepareStatement("SELECT id,participant,legal_name,institution_type,contact_email FROM sandbox.claim_invitation(?)")) {
                    p.setBytes(1, sha256(token.getBytes(StandardCharsets.US_ASCII)));
                    try (var r = p.executeQuery()) { r.next(); invitation = r.getObject(1, UUID.class); participant = r.getString(2); legalName = r.getString(3); type = r.getString(4); email = r.getString(5); }
                }
                if (!namesParticipant(client, participant))
                    throw new IllegalArgumentException("client certificate must be for clientAuth and name exactly urn:elepay:participant:" + participant);
                String login = "sbx_gw_" + participant.toLowerCase().replace('-', '_');
                String attestation = KeyAttestation.issue(participant, keyId, pq, ec, from, until, required("SANDBOX_AUTHORITY_KEY_ID"), authorityPq, authorityEc).encode();
                var at = OffsetDateTime.ofInstant(from, ZoneOffset.UTC); var to = OffsetDateTime.ofInstant(until, ZoneOffset.UTC);
                var responseTo = OffsetDateTime.ofInstant(responseUntil, ZoneOffset.UTC);
                update(owner, "INSERT INTO public.participants(id,display_name,institution_type,per_transfer,daily_limit) VALUES(?,?,?,1000000,100000000)", participant, legalName, type);
                update(owner, "INSERT INTO public.participant_certificates(fingerprint,participant,valid_from,valid_until) VALUES(?,?,?,?)",
                    fingerprint, participant, OffsetDateTime.ofInstant(client.getNotBefore().toInstant(), ZoneOffset.UTC), OffsetDateTime.ofInstant(client.getNotAfter().toInstant(), ZoneOffset.UTC));
                update(owner, "INSERT INTO public.participant_signing_keys(participant,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?,?,?,?,?,?)",
                    participant, keyId, pq.getEncoded(), ec.getEncoded(), at, to);
                update(owner, "INSERT INTO public.participant_key_attestations(participant,key_id,attestation) VALUES(?,?,?)", participant, keyId, attestation);
                update(owner, "INSERT INTO public.native_request_limits(participant,per_second,cop_per_minute) VALUES(?,200,1000)", participant);
                // Sandbox defaults: ordinary test traffic should not trip fraud holds; testers can tighten them per institution.
                update(owner, "INSERT INTO public.customer_risk_policy(participant,large_amount,new_payee_amount,flood_count,flood_amount) VALUES(?,1000000,500000,1000,100000000)", participant);
                String create;
                try (var p = owner.prepareStatement("SELECT format('CREATE ROLE %I LOGIN IN ROLE ipn_gateway NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 8 PASSWORD %L',?::text,?::text)")) {
                    p.setString(1, login); p.setString(2, password);
                    try (var r = p.executeQuery()) { r.next(); create = r.getString(1); }
                }
                try (var s = owner.createStatement()) { s.execute(create); }
                update(owner, "INSERT INTO public.gateway_principals(login,participant) VALUES(?::name,?)", login, participant);
                update(owner, "INSERT INTO public.gateway_response_keys(participant,login,key_id,ml_dsa,ecdsa,valid_from,valid_until) VALUES(?,?::name,?,?,?,?,?)",
                    participant, login, "ipn-response-" + participant.toLowerCase(), responsePq.getEncoded(), responseEc.getEncoded(), at, responseTo);
                update(owner, "INSERT INTO sandbox.institutions(participant,invitation,legal_name,contact_email,gateway_login) VALUES(?,?,?,?,?::name)", participant, invitation, legalName, email, login);
                event(owner, "REGISTER", participant, "certificate " + fingerprint.substring(0, 16) + ", key " + keyId);
                Files.createDirectories(outputDir);
                Path file = outputDir.resolve(participant + ".gateway-password");
                Files.writeString(file, password, StandardCharsets.US_ASCII);
                Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
                owner.commit();
                return new Registration(participant, login, file, fingerprint, keyId);
            } catch (Exception refused) {
                owner.rollback();
                try { owner.setAutoCommit(true); event(owner, "REGISTER_REFUSED", "unknown", refused.getClass().getSimpleName()); } catch (SQLException ignored) { /* audit best effort */ }
                throw refused;
            }
        }
    }

    /** The same identity rule the engine's gateway applies to every connection (ParticipantIngress.identityMatches). */
    static boolean namesParticipant(X509Certificate cert, String participant) throws Exception {
        var eku = cert.getExtendedKeyUsage();
        if (eku == null || !eku.contains("1.3.6.1.5.5.7.3.2") || cert.getSubjectAlternativeNames() == null) return false;
        int matching = 0;
        for (var name : cert.getSubjectAlternativeNames())
            if (name.size() >= 2 && Integer.valueOf(6).equals(name.get(0)) && name.get(1) instanceof String v && v.startsWith("urn:elepay:participant:")) {
                if (!v.equals("urn:elepay:participant:" + participant)) return false;
                matching++;
            }
        return matching == 1;
    }

    // ---------------------------------------------------------------- quick start (sandbox convenience)

    /**
     * Generates everything an institution needs on the operator's side and registers it in one go: client TLS key and
     * CA-issued certificate, message keys, its gateway's response keys (for the gateway's own signer) and a bundle for
     * {@code com.elepay.sandbox.client.IpnClient}. Convenient for testers; banks rehearsing production use invite and
     * register with keys they generated themselves. Needs SANDBOX_CA_DIR and CA_PASS_FILE (client CA keystore),
     * SANDBOX_GATEWAY_CA (PEM the gateways' server certificates chain to) and SANDBOX_SIGNER_ROOT.
     */
    public static Path quickstart(String participant, String legalName, String type, java.net.URI gateway, Path bundle) throws Exception {
        if (!"https".equals(gateway.getScheme()) || gateway.getPort() < 1) throw new IllegalArgumentException("gateway URL must be https://host:port");
        Path caDir = Path.of(required("SANDBOX_CA_DIR")), signer = Path.of(required("SANDBOX_SIGNER_ROOT")).resolve(participant);
        String caPass = Files.readString(Path.of(required("CA_PASS_FILE"))).strip();
        String token = invite(owner(), participant, legalName, type, "quickstart@sandbox.invalid", 30);
        Files.createDirectories(bundle);
        Files.setPosixFilePermissions(bundle, PosixFilePermissions.fromString("rwx------"));
        byte[] raw = new byte[18]; new SecureRandom().nextBytes(raw);
        String pass = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        writePrivate(bundle.resolve("client.pass"), pass);
        String p12 = bundle.resolve("client.p12").toString();
        keytool("-genkeypair", "-keystore", p12, "-storetype", "PKCS12", "-storepass", pass, "-alias", "client", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=" + participant + ",O=ELEPAY IPN Sandbox Participant", "-validity", "365");
        keytool("-certreq", "-keystore", p12, "-storepass", pass, "-alias", "client", "-file", bundle.resolve("client.csr").toString());
        keytool("-gencert", "-rfc", "-keystore", caDir.resolve("ca.p12").toString(), "-storepass", caPass, "-alias", "ca", "-infile", bundle.resolve("client.csr").toString(),
            "-outfile", bundle.resolve("client.pem").toString(), "-validity", "365", "-ext", "ku:c=digitalSignature", "-ext", "eku=clientAuth", "-ext", "bc:c=ca:false",
            "-ext", "SAN=uri:urn:elepay:participant:" + participant);
        keytool("-importcert", "-noprompt", "-keystore", p12, "-storepass", pass, "-alias", "client-ca", "-file", caDir.resolve("ca.pem").toString());
        keytool("-importcert", "-keystore", p12, "-storepass", pass, "-alias", "client", "-file", bundle.resolve("client.pem").toString());
        SettlementAgent.keygen(bundle, "message");
        SettlementAgent.keygen(signer, "response");
        for (String k : new String[]{"response-pq.spki", "response-ec.spki"}) Files.copy(signer.resolve(k), bundle.resolve(k));
        Files.copy(Path.of(required("SANDBOX_GATEWAY_CA")), bundle.resolve("gateway-ca.pem"));
        register(owner(), token, bundle.resolve("client.pem"), bundle.resolve("message-pq.spki"), bundle.resolve("message-ec.spki"), "k1", signer, signer);
        Files.writeString(signer.resolve("gateway.port"), Integer.toString(gateway.getPort()));
        Files.writeString(bundle.resolve("institution.properties"), "participant=" + participant + "\nkey_id=k1\nnetwork=" + NETWORK + "\ngateway=" + gateway + "\n");
        return bundle;
    }
    private static void writePrivate(Path file, String value) throws Exception {
        Files.writeString(file, value, StandardCharsets.US_ASCII);
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
    }
    private static void keytool(String... args) throws Exception {
        var cmd = new java.util.ArrayList<String>(); cmd.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString()); cmd.addAll(java.util.List.of(args));
        var p = new ProcessBuilder(cmd).redirectErrorStream(true).start(); byte[] out = p.getInputStream().readAllBytes();
        if (p.waitFor() != 0) throw new IllegalStateException("keytool failed: " + new String(out, StandardCharsets.UTF_8));
    }

    // ---------------------------------------------------------------- revocation

    /** Uses the engine's own emergency functions, then closes the login and records the reason. */
    public static void revoke(Connection owner, Connection emergency, String participant, String reason) throws SQLException {
        if (reason == null || reason.strip().length() < 3) throw new IllegalArgumentException("reason required");
        try (emergency) {
            emergency.setAutoCommit(false);
            for (String sql : new String[]{"SELECT gov_disable_gateway(?,?)", "SELECT gov_revoke_participant_credentials(?,?)", "SELECT gov_revoke_response_keys(?,?)"})
                try (var p = emergency.prepareStatement(sql)) { p.setString(1, participant); p.setString(2, reason); p.execute(); }
            emergency.commit();
        }
        try (owner) {
            owner.setAutoCommit(false);
            String login;
            try (var p = owner.prepareStatement("UPDATE sandbox.institutions SET access_revoked_at=clock_timestamp(),revoke_reason=? WHERE participant=? AND access_revoked_at IS NULL RETURNING gateway_login")) {
                p.setString(1, reason); p.setString(2, participant);
                try (var r = p.executeQuery()) { if (!r.next()) throw new SQLException("unknown or already revoked institution", "02000"); login = r.getString(1); }
            }
            String alter;
            try (var p = owner.prepareStatement("SELECT format('ALTER ROLE %I NOLOGIN',?::text)")) { p.setString(1, login); try (var r = p.executeQuery()) { r.next(); alter = r.getString(1); } }
            try (var s = owner.createStatement()) { s.execute(alter); }
            event(owner, "ACCESS_REVOKED", participant, reason);
            owner.commit();
        }
    }

    public static void list(Connection owner) throws Exception {
        try (owner; var s = owner.createStatement();
             var r = s.executeQuery("SELECT participant,legal_name,CASE WHEN access_revoked_at IS NULL THEN 'ACTIVE' ELSE 'REVOKED' END,onboarded_at FROM sandbox.institutions ORDER BY 1")) {
            while (r.next()) System.out.printf("%-20s %-40s %-8s %s%n", r.getString(1), r.getString(2), r.getString(3), r.getObject(4));
        }
        try (var c = owner(); var s = c.createStatement();
             var r = s.executeQuery("SELECT participant,legal_name,expires_at FROM sandbox.invitations WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp() ORDER BY 1")) {
            while (r.next()) System.out.printf("invited %-12s %-40s expires %s%n", r.getString(1), r.getString(2), r.getObject(3));
        }
    }

    // ---------------------------------------------------------------- helpers

    static Connection owner() throws Exception { return connect("SANDBOX_OWNER_DB_USER", "SANDBOX_OWNER_DB_PASSWORD_FILE"); }
    static Connection emergency() throws Exception { return connect("SANDBOX_EMERGENCY_DB_USER", "SANDBOX_EMERGENCY_DB_PASSWORD_FILE"); }
    private static Connection connect(String userVar, String passwordVar) throws Exception {
        String url = required("SANDBOX_DB_URL");
        boolean loopback = url.startsWith("jdbc:postgresql://127.0.0.1") || url.startsWith("jdbc:postgresql://localhost") || url.startsWith("jdbc:postgresql://[::1]");
        if (!loopback && !url.contains("sslmode=verify-full")) throw new IllegalStateException("SANDBOX_DB_URL must use sslmode=verify-full unless it is a loopback address");
        var props = new Properties();
        props.setProperty("user", required(userVar));
        props.setProperty("password", new String(SecretFiles.readChars(Path.of(required(passwordVar)))));
        return DriverManager.getConnection(url, props);
    }
    private static void update(Connection c, String sql, Object... args) throws SQLException {
        try (var p = c.prepareStatement(sql)) { for (int i = 0; i < args.length; i++) p.setObject(i + 1, args[i]); p.executeUpdate(); }
    }
    private static boolean exists(Connection c, String sql, String arg) throws SQLException {
        try (var p = c.prepareStatement(sql)) { p.setString(1, arg); try (var r = p.executeQuery()) { return r.next(); } }
    }
    private static void event(Connection c, String action, String participant, String detail) throws SQLException {
        update(c, "INSERT INTO sandbox.access_events(action,participant,detail) VALUES(?,?,?)", action, participant, detail.length() > 300 ? detail.substring(0, 300) : detail);
    }
    static byte[] sha256(byte[] b) throws Exception { return MessageDigest.getInstance("SHA-256").digest(b); }
    private static X509Certificate certificate(Path pem) throws Exception {
        try (var in = new ByteArrayInputStream(Files.readAllBytes(pem))) { return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in); }
    }
    private static PublicKey publicKey(Path spki, String algorithm) throws Exception {
        byte[] raw = Files.readAllBytes(spki);
        var key = KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(raw));
        if ("ML-DSA".equals(algorithm) && (raw.length < 1900 || raw.length > 2200)) throw new IllegalArgumentException(spki + " is not an ML-DSA-65 public key");
        return key;
    }
    private static PrivateKey privateKey(Path pk8, String algorithm) throws Exception {
        if (!PosixFilePermissions.toString(Files.getPosixFilePermissions(pk8)).matches("r[w-]-------")) throw new IllegalStateException(pk8 + " must be owner-only");
        return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(pk8)));
    }
    static String required(String name) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) throw new IllegalStateException(name + " is required");
        return v;
    }
    private static void need(String[] args, int n) { if (args.length != n) throw new IllegalArgumentException("expected " + (n - 1) + " arguments for " + args[0]); }
}
