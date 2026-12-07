package com.elepay.sandbox.dashboard;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.Executors;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * SANDBOX ONLY. Read-only dashboard for one institution at a time: overview, payments, refusals, fraud reviews,
 * settlement journal and reconciliation. Sign-in is invitation, password and authenticator-app code.
 *
 * Every page asks the database to resolve the session again (sandbox.dash_resolve): no permission is cached in this
 * process. Session cookies are random, HttpOnly, Secure and SameSite=Strict, and only their SHA-256 is stored. Forms
 * carry a per-session token; pages send a strict Content-Security-Policy and run no JavaScript.
 *
 * Environment: DASHBOARD_BIND (ip:port), DASHBOARD_KEYSTORE + DASHBOARD_KEYSTORE_PASSWORD_FILE (PKCS12 server
 * certificate), DASHBOARD_DB_URL, DASHBOARD_DB_USER, DASHBOARD_DB_PASSWORD_FILE.
 */
public final class Dashboard {
    private static final String COOKIE = "__Host-sbx_session";
    private static final ZoneId ACCRA = ZoneId.of("Africa/Accra");
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ACCRA);
    private final String url; private final Properties login;

    Dashboard(String url, Properties login) { this.url = url; this.login = login; }

    public static void main(String[] args) throws Exception {
        String[] bind = env("DASHBOARD_BIND").split(":");
        var props = new Properties();
        props.setProperty("user", env("DASHBOARD_DB_USER"));
        props.setProperty("password", secret("DASHBOARD_DB_PASSWORD_FILE"));
        var dashboard = new Dashboard(env("DASHBOARD_DB_URL"), props);
        var store = KeyStore.getInstance("PKCS12"); char[] pass = secret("DASHBOARD_KEYSTORE_PASSWORD_FILE").toCharArray();
        try (var in = Files.newInputStream(Path.of(env("DASHBOARD_KEYSTORE")))) { store.load(in, pass); }
        var km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()); km.init(store, pass);
        var tls = SSLContext.getInstance("TLSv1.3"); tls.init(km.getKeyManagers(), null, null);
        var server = HttpsServer.create(new InetSocketAddress(bind[0], Integer.parseInt(bind[1])), 64);
        server.setHttpsConfigurator(new HttpsConfigurator(tls));
        server.createContext("/", dashboard::handle);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        System.out.println("ELEPAY IPN sandbox dashboard on https://" + bind[0] + ":" + bind[1]);
    }

    // ------------------------------------------------------------------ routing

    void handle(HttpExchange x) throws IOException {
        try (x) {
            String path = x.getRequestURI().getPath(), method = x.getRequestMethod();
            if ("POST".equals(method) && !sameOrigin(x)) { send(x, 403, page("Refused", "<p>Cross-site request refused.</p>", null)); return; }
            switch (path) {
                case "/login" -> { if ("POST".equals(method)) signIn(x); else send(x, 200, loginPage(null)); }
                case "/accept" -> { if ("POST".equals(method)) register(x); else acceptPage(x); }
                case "/logout" -> signOut(x);
                case "/", "/payments", "/reviews", "/settlement", "/reconciliation" -> view(x, path);
                default -> send(x, 404, page("Not found", "<p>No such page.</p>", null));
            }
        } catch (Exception e) {
            System.err.println("dashboard: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            try { send(x, 500, page("Error", "<p>Something went wrong. Try again.</p>", null)); } catch (IOException ignored) { /* client gone */ }
        }
    }

    // ------------------------------------------------------------------ sign-in

    private void signIn(HttpExchange x) throws Exception {
        var f = form(x); String email = f.getOrDefault("email", "").trim().toLowerCase(); char[] password = f.getOrDefault("password", "").toCharArray();
        String token = newToken(); boolean ok = false;
        try (var c = db(); var p = c.prepareStatement("SELECT * FROM sandbox.dash_credentials(?)")) {
            p.setString(1, email);
            try (var r = p.executeQuery()) {
                if (!r.next()) { Passwords.burn(password); }
                else {
                    UUID id = r.getObject("user_id", UUID.class);
                    boolean good = !r.getBoolean("locked") && Passwords.verify(password, r.getString("password_hash"));
                    long step = good ? Totp.verify(r.getString("totp_secret"), f.get("code"), Instant.now().getEpochSecond()) : -1;
                    try (var s = c.prepareStatement("SELECT sandbox.dash_sign_in(?,?,?,?)")) {
                        s.setObject(1, id); s.setBoolean(2, good && step >= 0); s.setLong(3, step); s.setBytes(4, sha256(token));
                        try (var q = s.executeQuery()) { q.next(); ok = q.getBoolean(1); }
                    }
                }
            }
        }
        java.util.Arrays.fill(password, '\0');
        if (!ok) { send(x, 401, loginPage("Email, password or code not accepted. After 5 failures the account is locked for 15 minutes.")); return; }
        x.getResponseHeaders().add("Set-Cookie", COOKIE + "=" + token + "; Path=/; Secure; HttpOnly; SameSite=Strict");
        redirect(x, "/");
    }

    private void signOut(HttpExchange x) throws Exception {
        String token = cookie(x);
        if (token != null && "POST".equals(x.getRequestMethod()) && csrfOk(x, token, form(x)))
            try (var c = db(); var p = c.prepareStatement("SELECT sandbox.dash_sign_out(?)")) { p.setBytes(1, sha256(token)); p.execute(); }
        x.getResponseHeaders().add("Set-Cookie", COOKIE + "=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0");
        redirect(x, "/login");
    }

    private void acceptPage(HttpExchange x) throws Exception {
        String token = query(x).get("t");
        if (token == null) { send(x, 400, page("Invitation", "<p>Missing invitation.</p>", null)); return; }
        try (var c = db(); var p = c.prepareStatement("SELECT * FROM sandbox.dash_claim_invite(?)")) {
            p.setBytes(1, sha256(token));
            try (var r = p.executeQuery()) {
                r.next();
                send(x, 200, page("Set up your account", "<p>Invitation for <b>" + h(r.getString("email")) + "</b> at <b>" + h(r.getString("legal_name"))
                    + "</b> (" + h(r.getString("participant")) + ").</p><form method=post action=/accept><input type=hidden name=t value=\"" + h(token) + "\">"
                    + "<label>Password (at least " + Passwords.MIN_LENGTH + " characters)<input type=password name=password minlength=" + Passwords.MIN_LENGTH + " required autocomplete=new-password></label>"
                    + "<label>Repeat password<input type=password name=repeat required autocomplete=new-password></label><button>Continue</button></form>", null));
            }
        } catch (SQLException e) { send(x, 410, page("Invitation", "<p>This invitation is no longer valid. Ask your sandbox operator for a new one.</p>", null)); }
    }

    private void register(HttpExchange x) throws Exception {
        var f = form(x); String token = f.get("t"), password = f.getOrDefault("password", "");
        if (token == null || password.length() < Passwords.MIN_LENGTH || !password.equals(f.get("repeat"))) {
            send(x, 400, page("Set up your account", "<p>Passwords must match and be at least " + Passwords.MIN_LENGTH + " characters. Go back and try again.</p>", null)); return;
        }
        String secret = Totp.newSecret(), email, participant;
        try (var c = db()) {
            try (var p = c.prepareStatement("SELECT email,participant FROM sandbox.dash_claim_invite(?)")) {
                p.setBytes(1, sha256(token)); try (var r = p.executeQuery()) { r.next(); email = r.getString(1); participant = r.getString(2); }
            }
            try (var p = c.prepareStatement("SELECT sandbox.dash_register(?,?,?,?)")) {
                p.setBytes(1, sha256(token)); p.setObject(2, UUID.randomUUID()); p.setString(3, Passwords.hash(password.toCharArray())); p.setString(4, secret); p.execute();
            }
        } catch (SQLException e) { send(x, 410, page("Invitation", "<p>This invitation is no longer valid.</p>", null)); return; }
        String grouped = secret.replaceAll("(.{4})", "$1 ").trim();
        send(x, 200, page("Add your authenticator", "<p>Add this account to an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, ...) by entering the key below, then sign in with your email, password and the 6-digit code. The key is shown only once.</p>"
            + "<p class=key>" + h(grouped) + "</p><p class=small>Account: " + h(email) + " (" + h(participant) + "). Setup link for apps that accept it: <code>" + h(Totp.uri("ELEPAY IPN Sandbox", email, secret)) + "</code></p>"
            + "<p><a class=button href=/login>Sign in</a></p>", null));
    }

    // ------------------------------------------------------------------ pages

    private void view(HttpExchange x, String path) throws Exception {
        String token = cookie(x);
        if (token == null) { redirect(x, "/login"); return; }
        byte[] hash = sha256(token);
        try (var c = db()) {
            String body = switch (path) {
                case "/" -> overview(c, hash);
                case "/payments" -> payments(c, hash);
                case "/reviews" -> reviews(c, hash);
                case "/settlement" -> settlement(c, hash);
                default -> reconciliation(c, hash);
            };
            send(x, 200, page(title(path), body, token));
        } catch (SQLException e) {
            if ("28000".equals(e.getSQLState())) { redirect(x, "/login"); return; }
            throw e;
        }
    }

    private String overview(Connection c, byte[] s) throws SQLException {
        try (var p = c.prepareStatement("SELECT * FROM sandbox.dash_overview(?)")) {
            p.setBytes(1, s);
            try (var r = p.executeQuery()) {
                r.next();
                return "<h2>" + h(r.getString("legal_name")) + " <span class=muted>" + h(r.getString("participant")) + "</span></h2>"
                    + "<div class=tiles>" + tile("Available", ghs(r.getBigDecimal("available")), r.getBoolean("liquidity_low") ? "Below your liquidity floor" : null)
                    + tile("Held for payments in flight", ghs(r.getBigDecimal("reserved")), r.getLong("in_flight") + " in flight")
                    + tile("Funded (opening)", ghs(r.getBigDecimal("opening")), null)
                    + tile("Sent today", ghs(r.getBigDecimal("sent_value_today")), r.getLong("sent_today") + " settled")
                    + tile("Received today", ghs(r.getBigDecimal("received_value_today")), r.getLong("received_today") + " settled") + "</div>"
                    + "<p class=small>Synthetic funds only. Signed in as " + h(r.getString("email")) + ". Days run on Africa/Accra time.</p>";
            }
        }
    }
    private String payments(Connection c, byte[] s) throws SQLException {
        var out = new StringBuilder("<h2>Payments</h2><table><tr><th>Created</th><th>Direction</th><th>Counterparty</th><th class=num>Amount (GHS)</th><th>State</th><th>Decided</th><th>UETR</th></tr>");
        try (var p = c.prepareStatement("SELECT * FROM sandbox.dash_payments(?,200)")) {
            p.setBytes(1, s);
            try (var r = p.executeQuery()) {
                while (r.next()) out.append("<tr><td>").append(time(r, "created_at")).append("</td><td>").append(h(r.getString("direction"))).append("</td><td>")
                    .append(h(r.getString("counterparty"))).append("</td><td class=num>").append(amount(r.getBigDecimal("amount"))).append("</td><td>")
                    .append(state(r.getString("state"))).append("</td><td>").append(time(r, "decided_at")).append("</td><td class=mono>").append(h(r.getString("transfer"))).append("</td></tr>");
            }
        }
        out.append("</table><h3>Refused before any money moved</h3><table><tr><th>When</th><th>Operation</th><th>Reason</th><th>Request</th></tr>");
        try (var p = c.prepareStatement("SELECT * FROM sandbox.dash_refusals(?,100)")) {
            p.setBytes(1, s);
            try (var r = p.executeQuery()) {
                while (r.next()) out.append("<tr><td>").append(time(r, "processed_at")).append("</td><td>").append(h(r.getString("operation"))).append("</td><td>")
                    .append(h(r.getString("error_code"))).append("</td><td class=mono>").append(h(r.getString("request_id"))).append("</td></tr>");
            }
        }
        return out.append("</table>").toString();
    }
    private String reviews(Connection c, byte[] s) throws SQLException {
        var out = new StringBuilder("<h2>Fraud reviews</h2><p class=small>Payments to your customers that the switch's customer-protection rules held for your review. Answer them through your gateway (<code>ipn.customer.review</code>).</p><table><tr><th>Raised</th><th>Reason</th><th class=num>Amount (GHS)</th><th>Decision</th><th>Decided</th><th>Transfer</th></tr>");
        try (var p = c.prepareStatement("SELECT * FROM sandbox.dash_reviews(?)")) {
            p.setBytes(1, s);
            try (var r = p.executeQuery()) {
                while (r.next()) out.append("<tr><td>").append(time(r, "raised_at")).append("</td><td>").append(h(r.getString("reason"))).append("</td><td class=num>")
                    .append(amount(r.getBigDecimal("amount"))).append("</td><td>").append(r.getString("decision") == null ? "<span class=warn>Awaiting you</span>" : h(r.getString("decision")))
                    .append("</td><td>").append(time(r, "decided_at")).append("</td><td class=mono>").append(h(r.getString("transfer"))).append("</td></tr>");
            }
        }
        return out.append("</table>").toString();
    }
    private String settlement(Connection c, byte[] s) throws SQLException {
        var out = new StringBuilder("<h2>Settlement journal</h2><p class=small>Your entries in the hash-chained ledger. A published finality proof means the independent signer has signed the settled record; fetch it with <code>ipn.finality</code>.</p><table><tr><th>Shard</th><th>Seq</th><th>Entry</th><th>Counterparty</th><th class=num>Amount (GHS)</th><th>Finality</th><th>Entry hash</th></tr>");
        try (var p = c.prepareStatement("SELECT * FROM sandbox.dash_settlement(?,200)")) {
            p.setBytes(1, s);
            try (var r = p.executeQuery()) {
                while (r.next()) out.append("<tr><td>").append(r.getInt("shard")).append("</td><td>").append(r.getLong("shard_seq")).append("</td><td>").append(h(r.getString("direction")))
                    .append("</td><td>").append(h(r.getString("counterparty"))).append("</td><td class=num>").append(amount(r.getBigDecimal("amount"))).append("</td><td>")
                    .append(r.getBoolean("finality_published") ? "<span class=ok>Published</span>" : "<span class=muted>Pending</span>").append("</td><td class=mono>")
                    .append(h(r.getString("entry_hash").substring(0, 16))).append("…</td></tr>");
            }
        }
        return out.append("</table>").toString();
    }
    private String reconciliation(Connection c, byte[] s) throws SQLException {
        try (var p = c.prepareStatement("SELECT * FROM sandbox.dash_reconciliation(?)")) {
            p.setBytes(1, s);
            try (var r = p.executeQuery()) {
                r.next();
                boolean ok = r.getBoolean("balanced"); long alarms = r.getLong("open_witness_alarms");
                return "<h2>Reconciliation</h2><p class=" + (ok && alarms == 0 ? "ok" : "warn") + ">" + (ok && alarms == 0 ? "Balanced: your funding and ledger explain your balance exactly." : "Not balanced, or the witness has an open alarm for you. Contact the sandbox operator.") + "</p>"
                    + "<table><tr><th>Item</th><th class=num>GHS</th></tr>"
                    + row("Signed funding from the settlement agent (FUND − DEFUND)", r.getBigDecimal("signed_funding"))
                    + row("Opening balance recorded by the switch", r.getBigDecimal("opening"))
                    + row("+ credits in the journal", r.getBigDecimal("credits")) + row("− debits in the journal", r.getBigDecimal("debits"))
                    + row("= expected balance", r.getBigDecimal("expected_total")) + row("Actual balance (available + held)", r.getBigDecimal("actual_total"))
                    + row("of which held for payments in flight", r.getBigDecimal("reserved")) + "</table>"
                    + "<p class=small>Open witness alarms for you: " + alarms + ". The outside witness recomputes every balance from signed funding and bank-signed settlements only.</p>";
            }
        }
    }

    // ------------------------------------------------------------------ html

    private String loginPage(String error) {
        return page("Sign in", (error == null ? "" : "<p class=warn>" + h(error) + "</p>")
            + "<form method=post action=/login><label>Email<input type=email name=email required autocomplete=username></label>"
            + "<label>Password<input type=password name=password required autocomplete=current-password></label>"
            + "<label>Authenticator code<input name=code inputmode=numeric pattern=\"[0-9]{6}\" maxlength=6 required autocomplete=one-time-code></label><button>Sign in</button></form>"
            + "<p class=small>Access is by invitation from the sandbox operator.</p>", null);
    }
    private static String page(String title, String body, String session) {
        String nav = session == null ? "" : "<nav><a href=/>Overview</a><a href=/payments>Payments</a><a href=/reviews>Fraud reviews</a><a href=/settlement>Settlement</a><a href=/reconciliation>Reconciliation</a>"
            + "<form method=post action=/logout class=inline><input type=hidden name=csrf value=\"" + csrf(session) + "\"><button class=link>Sign out</button></form></nav>";
        return "<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>" + h(title) + " · ELEPAY IPN Sandbox</title><style>"
            + "body{font:15px/1.5 system-ui,sans-serif;margin:0;color:#1d2433;background:#f6f7f9}header{background:#12324f;color:#fff;padding:12px 24px;display:flex;gap:16px;align-items:baseline}"
            + "header b{font-size:17px}header span{opacity:.75;font-size:13px}main{max-width:1100px;margin:24px auto;padding:0 24px}nav{display:flex;gap:18px;margin-bottom:20px;align-items:center;flex-wrap:wrap}"
            + "nav a{color:#12324f;font-weight:600;text-decoration:none}table{border-collapse:collapse;width:100%;background:#fff;margin:8px 0 24px}th,td{padding:7px 10px;border-bottom:1px solid #e3e6eb;text-align:left;font-size:14px}"
            + "th{background:#eef1f5;font-weight:600}.num{text-align:right;font-variant-numeric:tabular-nums}.mono{font-family:ui-monospace,monospace;font-size:12px}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}"
            + ".tile{background:#fff;border:1px solid #e3e6eb;border-radius:8px;padding:14px}.tile .v{font-size:22px;font-weight:650;font-variant-numeric:tabular-nums}.tile .l,.small,.muted{color:#5b6577;font-size:13px}"
            + "form{display:grid;gap:12px;max-width:380px}label{display:grid;gap:4px;font-weight:600}input{padding:8px;border:1px solid #b9c0cc;border-radius:6px;font:inherit}button,.button{background:#12324f;color:#fff;border:0;border-radius:6px;padding:9px 14px;font:inherit;cursor:pointer;text-decoration:none;display:inline-block}"
            + ".inline{display:inline}.link{background:none;color:#12324f;padding:0;font-weight:600}.ok{color:#11743a;font-weight:600}.warn{color:#a4400d;font-weight:600}.key{font:600 20px ui-monospace,monospace;letter-spacing:1px;background:#fff;padding:12px;border:1px dashed #b9c0cc;display:inline-block}code{font-size:12px;word-break:break-all}"
            + "</style></head><body><header><b>ELEPAY IPN Sandbox</b><span>Synthetic funds only · not a live payment network</span></header><main>" + nav + "<h1>" + h(title) + "</h1>" + body + "</main></body></html>";
    }
    private static String tile(String label, String value, String note) {
        return "<div class=tile><div class=l>" + h(label) + "</div><div class=v>" + value + "</div>" + (note == null ? "" : "<div class=small>" + h(note) + "</div>") + "</div>";
    }
    private static String row(String label, BigDecimal v) { return "<tr><td>" + h(label) + "</td><td class=num>" + amount(v) + "</td></tr>"; }
    private static String title(String path) {
        return switch (path) { case "/payments" -> "Payments"; case "/reviews" -> "Fraud reviews"; case "/settlement" -> "Settlement"; case "/reconciliation" -> "Reconciliation"; default -> "Overview"; };
    }
    private static String state(String s) {
        return switch (s) { case "SETTLED_FINAL" -> "<span class=ok>Settled</span>"; case "REJECTED" -> "<span class=warn>Rejected</span>"; case "PENDING_INQUIRY" -> "Awaiting answer (inquiry)"; default -> "In flight"; };
    }
    private static String ghs(BigDecimal v) { return "GH₵ " + amount(v); }
    private static String amount(BigDecimal v) { return v == null ? "" : String.format("%,.2f", v); }
    private static String time(java.sql.ResultSet r, String col) throws SQLException {
        var t = r.getObject(col, java.time.OffsetDateTime.class); return t == null ? "" : TIME.format(t.toInstant());
    }
    static String h(String s) {
        if (s == null) return "";
        var out = new StringBuilder(s.length());
        for (char ch : s.toCharArray()) switch (ch) {
            case '<' -> out.append("&lt;"); case '>' -> out.append("&gt;"); case '&' -> out.append("&amp;"); case '"' -> out.append("&quot;"); case '\'' -> out.append("&#39;");
            default -> out.append(ch);
        }
        return out.toString();
    }

    // ------------------------------------------------------------------ http plumbing

    private static void send(HttpExchange x, int status, String html) throws IOException {
        byte[] b = html.getBytes(StandardCharsets.UTF_8); var hd = x.getResponseHeaders();
        hd.set("Content-Type", "text/html; charset=utf-8");
        hd.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        hd.set("X-Content-Type-Options", "nosniff"); hd.set("Referrer-Policy", "no-referrer"); hd.set("Cache-Control", "no-store");
        hd.set("Strict-Transport-Security", "max-age=31536000"); hd.set("X-Frame-Options", "DENY");
        x.sendResponseHeaders(status, b.length); x.getResponseBody().write(b);
    }
    private static void redirect(HttpExchange x, String to) throws IOException {
        x.getResponseHeaders().set("Location", to); x.getResponseHeaders().set("Cache-Control", "no-store"); x.sendResponseHeaders(303, -1);
    }
    /** Browsers send Origin on POST; a different origin is a cross-site request. */
    private static boolean sameOrigin(HttpExchange x) {
        String origin = x.getRequestHeaders().getFirst("Origin"), host = x.getRequestHeaders().getFirst("Host");
        return origin == null || (host != null && origin.equals("https://" + host));
    }
    private static boolean csrfOk(HttpExchange x, String session, Map<String, String> f) { return MessageDigest.isEqual(csrf(session).getBytes(), f.getOrDefault("csrf", "").getBytes()); }
    private static String csrf(String session) {
        try { return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(("csrf|" + session).getBytes(StandardCharsets.US_ASCII))); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    private static String cookie(HttpExchange x) {
        for (String header : x.getRequestHeaders().getOrDefault("Cookie", java.util.List.of()))
            for (String part : header.split(";")) { var kv = part.trim().split("=", 2); if (kv.length == 2 && COOKIE.equals(kv[0]) && kv[1].matches("[A-Za-z0-9_-]{43}")) return kv[1]; }
        return null;
    }
    private static Map<String, String> form(HttpExchange x) throws IOException { return parse(new String(x.getRequestBody().readNBytes(8192), StandardCharsets.UTF_8)); }
    private static Map<String, String> query(HttpExchange x) { String q = x.getRequestURI().getRawQuery(); return parse(q == null ? "" : q); }
    private static Map<String, String> parse(String s) {
        var m = new HashMap<String, String>();
        for (String kv : s.split("&")) { int i = kv.indexOf('='); if (i > 0) m.putIfAbsent(URLDecoder.decode(kv.substring(0, i), StandardCharsets.UTF_8), URLDecoder.decode(kv.substring(i + 1), StandardCharsets.UTF_8)); }
        return m;
    }
    private static String newToken() { byte[] b = new byte[32]; new SecureRandom().nextBytes(b); return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
    static byte[] sha256(String s) throws Exception { return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.US_ASCII)); }
    private Connection db() throws SQLException { return DriverManager.getConnection(url, login); }
    private static String env(String name) { String v = System.getenv(name); if (v == null || v.isBlank()) throw new IllegalStateException(name + " is required"); return v; }
    private static String secret(String var) throws IOException {
        Path p = Path.of(env(var));
        if (!java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(p)).matches("r[w-]-------")) throw new IllegalStateException(var + " must be owner-only");
        return Files.readString(p).strip();
    }
}
