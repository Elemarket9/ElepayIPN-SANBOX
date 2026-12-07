package com.elepay.sandbox.client;

import com.elepay.ipn.kernel.HybridVerifier;
import com.elepay.ipn.kernel.NativeResponseSigner;
import com.elepay.ipn.kernel.SigningDomain;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Client for one institution's gateway on the ELEPAY IPN sandbox: mutual TLS with the institution's client
 * certificate, every request signed with its ML-DSA-65 + ECDSA message keys, every response's signature checked
 * against the gateway's response keys. The same calls work against a production network with a different
 * {@link Config#network()}.
 */
public final class IpnClient {
    /** Everything an institution needs; {@link #fromBundle(Path)} reads the quick-start bundle layout. */
    public record Config(URI gateway, String participant, String keyId, String network, Path pqKey, Path ecKey,
                         Path clientP12, char[] clientPassword, Path gatewayCa, Path responsePq, Path responseEc) {
        public static Config fromBundle(Path bundle) throws Exception {
            var p = new java.util.Properties();
            try (InputStream in = Files.newInputStream(bundle.resolve("institution.properties"))) { p.load(in); }
            return new Config(URI.create(p.getProperty("gateway")), p.getProperty("participant"), p.getProperty("key_id"), p.getProperty("network"),
                bundle.resolve("message-pq.pk8"), bundle.resolve("message-ec.pk8"), bundle.resolve("client.p12"),
                Files.readString(bundle.resolve("client.pass")).strip().toCharArray(), bundle.resolve("gateway-ca.pem"),
                bundle.resolve("response-pq.spki"), bundle.resolve("response-ec.spki"));
        }
    }
    /** A sent request and the gateway's verified reply. */
    public record Reply(UUID requestId, String operation, int status, String body) {
        public String field(String name) {
            // Possessive quantifiers: no backtracking stack, even over a large base64 field.
            var m = Pattern.compile("\"" + Pattern.quote(name) + "\":(\"((?:[^\"\\\\]++|\\\\.)*+)\"|[-0-9.]+|true|false|null)").matcher(body);
            if (!m.find()) return null;
            return m.group(2) != null ? m.group(2) : m.group(1);
        }
    }

    private final Config config;
    private final HttpClient http;
    private final PrivateKey pq, ec;
    private final PublicKey responsePq, responseEc;
    private final SigningDomain domain;

    public IpnClient(Config config) throws Exception {
        this.config = config;
        this.domain = SigningDomain.production(config.network());
        this.pq = KeyFactory.getInstance("ML-DSA").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(config.pqKey())));
        this.ec = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(config.ecKey())));
        this.responsePq = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(config.responsePq())));
        this.responseEc = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(config.responseEc())));
        var identity = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(config.clientP12())) { identity.load(in, config.clientPassword()); }
        var km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()); km.init(identity, config.clientPassword());
        var trust = KeyStore.getInstance("PKCS12"); trust.load(null, null);
        try (var in = Files.newInputStream(config.gatewayCa())) { trust.setCertificateEntry("gateway-ca", CertificateFactory.getInstance("X.509").generateCertificate(in)); }
        var tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); tm.init(trust);
        var tls = SSLContext.getInstance("TLSv1.3"); tls.init(km.getKeyManagers(), tm.getTrustManagers(), null);
        // Gateways are reached directly; set SANDBOX_CLIENT_USE_PROXY=1 to go through the JVM's configured proxy instead.
        var builder = HttpClient.newBuilder().sslContext(tls).connectTimeout(Duration.ofSeconds(10));
        if (!"1".equals(System.getenv("SANDBOX_CLIENT_USE_PROXY"))) builder.proxy(HttpClient.Builder.NO_PROXY);
        this.http = builder.build();
    }

    public String participant() { return config.participant(); }

    /**
     * What an attacker changes about a request. {@link #NONE} sends an honest request. Used by the security evaluation
     * pack ({@code IsolationAttacks}) to check the gateway refuses each forgery.
     */
    public record Forgery(String claimedParticipant, Instant time, byte[] signedBody, boolean corruptPq, boolean dropEc) {
        public static final Forgery NONE = new Forgery(null, null, null, false, false);
        public static Forgery claiming(String participant) { return new Forgery(participant, null, null, false, false); }
        public static Forgery at(Instant time) { return new Forgery(null, time, null, false, false); }
        public static Forgery signing(byte[] otherBody) { return new Forgery(null, null, otherBody, false, false); }
        public static Forgery flippedPq() { return new Forgery(null, null, null, true, false); }
        public static Forgery droppedEc() { return new Forgery(null, null, null, false, true); }
    }
    /** A signed request ready to send; sending it twice is a replay. */
    public record Prepared(HybridVerifier.Message message, HttpRequest request) {}

    /** Signs and sends one operation; refuses a reply whose response signature does not verify. */
    public Reply send(String path, String operation, byte[] body) throws Exception { return dispatch(prepare(path, operation, body, Forgery.NONE), true); }

    public Prepared prepare(String path, String operation, byte[] body, Forgery f) throws Exception {
        var m = new HybridVerifier.Message(f.claimedParticipant() == null ? config.participant() : f.claimedParticipant(), config.keyId(), operation,
            UUID.randomUUID(), f.time() == null ? Instant.now() : f.time(), body);
        byte[] input = HybridVerifier.signingInput(f.signedBody() == null ? m : new HybridVerifier.Message(m.participant(), m.keyId(), operation,
            m.requestId(), m.timestamp(), f.signedBody()), domain);
        var b64 = Base64.getEncoder();
        byte[] pqSig = sign("ML-DSA-65", pq, input);
        if (f.corruptPq()) pqSig[pqSig.length / 2] ^= 1;
        var b = HttpRequest.newBuilder(config.gateway().resolve(path)).timeout(Duration.ofSeconds(15))
            .header("X-IPN-Operation", operation).header("X-IPN-Key", config.keyId()).header("X-IPN-Request", m.requestId().toString())
            .header("X-IPN-Time", m.timestamp().toString()).header("X-IPN-PQ", b64.encodeToString(pqSig));
        if (!f.dropEc()) b.header("X-IPN-EC", b64.encodeToString(sign("SHA256withECDSA", ec, input)));
        return new Prepared(m, b.POST(HttpRequest.BodyPublishers.ofByteArray(body)).build());
    }

    /**
     * Sends a prepared request. With {@code verify}, a reply whose response signature does not verify is refused;
     * without it (attack checks only) the status and body are returned as received.
     */
    public Reply dispatch(Prepared p, boolean verify) throws Exception {
        var m = p.message(); String operation = m.operation();
        var response = http.send(p.request(), HttpResponse.BodyHandlers.ofString());
        if (!verify) return new Reply(m.requestId(), operation, response.statusCode(), response.body());
        var h = response.headers(); var d = Base64.getDecoder();
        var keyId = h.firstValue("X-IPN-Response-Key");
        if (keyId.isEmpty()) throw new SecurityException("unsigned gateway response (HTTP " + response.statusCode() + ")");
        var proof = new NativeResponseSigner.Proof(keyId.get(), Instant.parse(h.firstValue("X-IPN-Response-Time").orElseThrow()),
            d.decode(h.firstValue("X-IPN-Response-PQ").orElseThrow()), d.decode(h.firstValue("X-IPN-Response-EC").orElseThrow()));
        byte[] signed = NativeResponseSigner.input(m.participant(), m.requestId(), operation, response.statusCode(), proof.keyId(), proof.time(),
            response.body().getBytes(StandardCharsets.UTF_8), domain);
        if (!NativeResponseSigner.verify(responsePq, responseEc, signed, proof)) throw new SecurityException("gateway response signature does not verify");
        return new Reply(m.requestId(), operation, response.statusCode(), response.body());
    }
    private Reply send(String path, String operation, String body) throws Exception { return send(path, operation, body.getBytes(StandardCharsets.UTF_8)); }

    // ---- convenience calls for the native participant API ----
    public Reply submit(String operation, byte[] isoEnvelope) throws Exception { return send("/v1/messages", operation, isoEnvelope); }
    public Reply status(UUID requestId) throws Exception { return send("/v1/requests/status", "ipn.status", requestId.toString()); }
    public Reply events(long cursor) throws Exception { return send("/v1/events", "ipn.events", Long.toString(cursor)); }
    public Reply delivery(UUID transfer) throws Exception { return send("/v1/delivery", "ipn.delivery", transfer.toString()); }
    public Reply participants() throws Exception { return send("/v1/participants", "ipn.directory.list", "0"); }
    public Reply liquidity() throws Exception { return send("/v1/liquidity", "ipn.liquidity", "0"); }
    public Reply liquidityAlerts(long cursor) throws Exception { return send("/v1/liquidity/alerts", "ipn.liquidity.alerts", Long.toString(cursor)); }
    public Reply nameEnquiry(String receiver, String account) throws Exception { return send("/v1/cop/request", "ipn.cop.request", receiver + "|" + account); }
    public Reply nameEnquiryStatus(UUID lookupRequest, int waitSeconds) throws Exception { return send("/v1/cop/status", "ipn.cop.status", lookupRequest + "|" + waitSeconds); }
    public Reply pendingLookups(int waitSeconds) throws Exception { return send("/v1/cop/pending", "ipn.cop.pending", Integer.toString(waitSeconds)); }
    public Reply answerLookup(String lookupId, String accountName) throws Exception {
        return send("/v1/cop/answer", "ipn.cop.answer", accountName == null ? lookupId + "|NOT_FOUND"
            : lookupId + "|FOUND|" + Base64.getEncoder().encodeToString(accountName.getBytes(StandardCharsets.UTF_8)));
    }
    public Reply settlementProof(UUID transfer) throws Exception { return send("/v1/settlement-proof", "ipn.settlement.proof", transfer.toString()); }

    /** Polls the request's status until its body mentions {@code want} (for example "ACSC"), or fails with the last reply. */
    public Reply await(UUID requestId, String want, Duration timeout) throws Exception {
        Instant end = Instant.now().plus(timeout); Reply last = null;
        while (Instant.now().isBefore(end)) {
            last = status(requestId);
            if (last.body().contains("\"" + want + "\"")) return last;
            String error = last.field("errorCode");
            if (error != null && !"null".equals(error)) return last;
            Thread.sleep(200);
        }
        throw new java.util.concurrent.TimeoutException("waited for " + want + ": " + (last == null ? "no reply" : last.body()));
    }

    /**
     * Waits for the transfer's final event in this institution's event stream and returns its kind,
     * TRANSFER_SETTLED or TRANSFER_REJECTED. (A sender's own pacs.008 request stays PDNG; the outcome arrives here.)
     */
    public String awaitOutcome(UUID transfer, Duration timeout) throws Exception {
        Instant end = Instant.now().plus(timeout); long cursor = 0;
        var p = Pattern.compile("\\{\"sequence\":(\\d++),\"transferId\":\"" + transfer + "\",\"kind\":\"(TRANSFER_SETTLED|TRANSFER_REJECTED)\"");
        while (Instant.now().isBefore(end)) {
            var page = events(cursor);
            var m = p.matcher(page.body());
            if (m.find()) return m.group(2);
            String next = page.field("nextCursor");
            if (next != null && Long.parseLong(next) > cursor) { cursor = Long.parseLong(next); continue; }
            Thread.sleep(200);
        }
        throw new java.util.concurrent.TimeoutException("no outcome for transfer " + transfer);
    }

    private static byte[] sign(String algorithm, PrivateKey key, byte[] input) throws Exception {
        var s = Signature.getInstance(algorithm); s.initSign(key); s.update(input); return s.sign();
    }
}
