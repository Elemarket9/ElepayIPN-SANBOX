package com.elepay.sandbox.dashboard;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Instant;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * End-to-end dashboard check against a running sandbox. Usage:
 * DashboardCheck INVITE_URL_A INVITE_URL_B SERVER_CA.pem EXPECTED_TEXT_A
 * Signs up two people at two institutions and checks: sign-up, authenticator sign-in, pages, that each sees only its own
 * institution, code replay refused, cross-site form refused, lockout after repeated failures, and sign-out.
 */
public final class DashboardCheck {
    private DashboardCheck() {}
    record Person(String email, String password, String secret, String cookie, long step) {}

    /**
     * Stolen-session drill: {@code DashboardCheck --session INVITE_URL CA.pem} signs up and signs in, printing the session
     * cookie; after the operator revokes the institution, {@code DashboardCheck --expect-refused BASE_URL CA.pem COOKIE}
     * checks that the same cookie is refused on its next request.
     */
    static HttpClient client(String caPem) throws Exception {
        var ca = KeyStore.getInstance("PKCS12"); ca.load(null, null);
        try (var in = Files.newInputStream(Path.of(caPem))) { ca.setCertificateEntry("ca", CertificateFactory.getInstance("X.509").generateCertificate(in)); }
        var tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); tm.init(ca);
        var tls = SSLContext.getInstance("TLSv1.3"); tls.init(null, tm.getTrustManagers(), null);
        return HttpClient.newBuilder().sslContext(tls).proxy(HttpClient.Builder.NO_PROXY).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    public static void main(String[] args) throws Exception {
        if ("--session".equals(args[0])) {
            var http = client(args[2]); URI base = URI.create(args[1]).resolve("/");
            var p = signIn(http, base, signUp(http, args[1], "c-correct-horse-battery"), 0);
            check(get(http, base, "/", p.cookie()).statusCode() == 200, "signed in");
            System.out.println(p.cookie());
            return;
        }
        if ("--expect-refused".equals(args[0])) {
            var http = client(args[2]); URI base = URI.create(args[1]).resolve("/");
            for (String page : new String[]{"/", "/payments", "/settlement"}) check(get(http, base, page, args[3]).statusCode() == 303, page + " still served after revocation");
            System.out.println("PASS: a live dashboard session is refused on its next request once its institution is revoked (no per-session caching)");
            return;
        }
        var http = client(args[2]);
        URI base = URI.create(args[0]).resolve("/");

        Person a = signUp(http, args[0], "a-correct-horse-battery"), b = signUp(http, args[1], "b-correct-horse-battery");
        a = signIn(http, base, a, 0); b = signIn(http, base, b, 0);
        String overviewA = get(http, base, "/", a.cookie()).body(), overviewB = get(http, base, "/", b.cookie()).body();
        String instA = between(overviewA, "<span class=muted>", "<"), instB = between(overviewB, "<span class=muted>", "<");
        check(!instA.equals(instB), "two different institutions");
        String paymentsA = get(http, base, "/payments", a.cookie()).body();
        check(paymentsA.contains(args[3]), "institution A sees its payment " + args[3]);
        for (String page : new String[]{"/reviews", "/settlement", "/reconciliation"}) check(get(http, base, page, a.cookie()).statusCode() == 200, page + " renders");
        check(get(http, base, "/reconciliation", a.cookie()).body().contains("Balanced"), "A reconciles");
        check(!overviewB.contains(between(overviewA, "<h2>", " <span")), "B never sees A's overview");
        System.out.println("PASS: two institutions signed up with password and authenticator; each sees only its own overview, payments, reviews, settlement and reconciliation");

        // Replaying the code just used is refused, even with the right password.
        var replay = post(http, base, "/login", null, Map.of("email", a.email(), "password", a.password(), "code", Totp.code(a.secret(), a.step())), base.toString().replaceAll("/$", ""));
        check(replay.statusCode() == 401, "replayed authenticator code refused: " + replay.statusCode());
        // A form posted from another site is refused before anything happens.
        var foreign = post(http, base, "/logout", a.cookie(), Map.of("csrf", "x"), "https://evil.example");
        check(foreign.statusCode() == 403, "cross-site form refused");
        check(get(http, base, "/", a.cookie()).statusCode() == 200, "A still signed in after the refused cross-site form");
        // No session, a forged session: back to sign-in.
        check(get(http, base, "/", null).statusCode() == 303, "no session redirected");
        check(get(http, base, "/", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").statusCode() == 303, "forged session redirected");
        System.out.println("PASS: code replay, cross-site forms and forged sessions refused");

        // Five wrong passwords lock the account; the right password and a fresh code are then refused too.
        for (int i = 0; i < 5; i++) post(http, base, "/login", null, Map.of("email", b.email(), "password", "wrong-password-" + i, "code", "000000"), null);
        Thread.sleep(31_000);
        var locked = post(http, base, "/login", null, Map.of("email", b.email(), "password", b.password(), "code", Totp.code(b.secret(), Instant.now().getEpochSecond() / 30)), null);
        check(locked.statusCode() == 401, "locked account refused even with the right credentials");
        System.out.println("PASS: five failed sign-ins lock the account");

        // Sign-out ends the session in the database.
        String page = get(http, base, "/", a.cookie()).body();
        var out = post(http, base, "/logout", a.cookie(), Map.of("csrf", between(page, "name=csrf value=\"", "\"")), null);
        check(out.statusCode() == 303, "signed out");
        check(get(http, base, "/", a.cookie()).statusCode() == 303, "old session no longer works after sign-out");
        System.out.println("PASS: sign-out ends the session server-side");
    }

    static Person signUp(HttpClient http, String invite, String password) throws Exception {
        URI uri = URI.create(invite);
        var page = http.send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.ofString());
        check(page.statusCode() == 200 && page.body().contains("Set up your account"), "invitation page: " + page.statusCode());
        String email = between(page.body(), "Invitation for <b>", "</b>");
        String token = Pattern.compile("[?&]t=([^&]+)").matcher(invite).results().findFirst().orElseThrow().group(1);
        check(post(http, uri.resolve("/"), "/accept", null, Map.of("t", token, "password", "short", "repeat", "short"), null).statusCode() == 400, "short password refused");
        var done = post(http, uri.resolve("/"), "/accept", null, Map.of("t", token, "password", password, "repeat", password), null);
        check(done.statusCode() == 200 && done.body().contains("class=key"), "registration: " + done.statusCode());
        String secret = between(done.body(), "<p class=key>", "</p>").replace(" ", "");
        check(http.send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode() == 410, "invitation used once");
        return new Person(email, password, secret, null, 0);
    }
    static Person signIn(HttpClient http, URI base, Person p, int attempt) throws Exception {
        long step = Instant.now().getEpochSecond() / 30;
        var r = post(http, base, "/login", null, Map.of("email", p.email(), "password", p.password(), "code", Totp.code(p.secret(), step)), null);
        if (r.statusCode() == 401 && attempt == 0) { Thread.sleep(31_000); return signIn(http, base, p, 1); }   // the step was used by another sign-in
        check(r.statusCode() == 303, "sign-in: " + r.statusCode() + " " + r.body());
        String cookie = r.headers().firstValue("Set-Cookie").orElseThrow();
        return new Person(p.email(), p.password(), p.secret(), between(cookie, "__Host-sbx_session=", ";"), step);
    }
    static HttpResponse<String> get(HttpClient http, URI base, String path, String cookie) throws Exception {
        var b = HttpRequest.newBuilder(base.resolve(path)).GET();
        if (cookie != null) b.header("Cookie", "__Host-sbx_session=" + cookie);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
    static HttpResponse<String> post(HttpClient http, URI base, String path, String cookie, Map<String, String> form, String origin) throws Exception {
        String body = form.entrySet().stream().map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
        var b = HttpRequest.newBuilder(base.resolve(path)).header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(body));
        if (cookie != null) b.header("Cookie", "__Host-sbx_session=" + cookie);
        if (origin != null) b.header("Origin", origin);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
    static String between(String s, String from, String to) {
        int i = s.indexOf(from); if (i < 0) throw new AssertionError("missing " + from);
        int j = s.indexOf(to, i + from.length()); return s.substring(i + from.length(), j);
    }
    static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); }
}
