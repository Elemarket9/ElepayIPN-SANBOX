package com.elepay.sandbox.client;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * A simulated institution for the sandbox: a synthetic customer book, a core-banking loop that answers incoming
 * credits (ACSP for known accounts, RJCT AC01 otherwise) and name enquiries, and an optional traffic generator.
 * Customers are invented from a fixed list of common Ghanaian names; there are no real people or Ghana Card numbers.
 *
 * Usage: SyntheticBank BUNDLE_DIR [PAYMENTS_PER_MINUTE [RECEIVER...]]
 */
public final class SyntheticBank {
    private static final String[] GIVEN = {"Ama", "Kofi", "Akosua", "Kwame", "Abena", "Yaw", "Efua", "Kojo", "Adwoa", "Kwabena", "Esi", "Kweku", "Afua", "Fiifi", "Akua", "Yaa"};
    private static final String[] FAMILY = {"Mensah", "Boateng", "Owusu", "Asante", "Osei", "Agyeman", "Appiah", "Darko", "Ofori", "Amponsah", "Quaye", "Tetteh", "Annan", "Addo"};

    private final IpnClient client;
    private final Map<String, String> customers = new ConcurrentHashMap<>();   // account -> name
    private final AtomicLong accepted = new AtomicLong(), rejected = new AtomicLong(), lookups = new AtomicLong();
    private long cursor;

    public SyntheticBank(IpnClient client, int customers, long seed) {
        this.client = client;
        var random = new Random(seed);
        for (int i = 1; i <= customers; i++)
            this.customers.put(String.format("%s-%06d", client.participant().replace("SBX-", ""), i),
                GIVEN[random.nextInt(GIVEN.length)] + " " + FAMILY[random.nextInt(FAMILY.length)]);
    }
    public Map<String, String> customers() { return Map.copyOf(customers); }
    public long accepted() { return accepted.get(); }
    public long rejected() { return rejected.get(); }
    public long lookups() { return lookups.get(); }

    /** One pass of the core-banking loop: answers every new incoming credit and pending name lookup. */
    public int serveOnce() throws Exception {
        int handled = 0;
        var events = client.events(cursor);
        var m = Pattern.compile("\\{\"sequence\":(\\d+),\"transferId\":\"([0-9a-f-]{36})\",\"kind\":\"([A-Z_]+)\",\"sender\":\"[^\"]*\",\"receiver\":\"([^\"]*)\"").matcher(events.body());
        // The cursor moves past an event only once it is handled, so a failed call (a timeout, a restart) is retried on
        // the next pass instead of leaving the payment unanswered and its hold in place.
        while (m.find()) {
            long sequence = Long.parseLong(m.group(1));
            String kind = m.group(3);
            if (client.participant().equals(m.group(4)) && ("TRANSFER_RESERVED".equals(kind) || "INQUIRY_REQUIRED".equals(kind))) {
                var delivery = client.delivery(UUID.fromString(m.group(2)));
                if (delivery.status() == 200 && delivery.field("envelopeBase64") != null) {
                    var credit = Iso.readCredit(Base64.getDecoder().decode(delivery.field("envelopeBase64")));
                    boolean known = customers.containsKey(credit.creditorAccount());
                    var answer = client.submit("pacs.002", Iso.answer(client.participant(), credit, known, known ? null : "AC01"));
                    if (answer.status() >= 300) throw new IllegalStateException("answer to " + credit.uetr() + " refused: HTTP " + answer.status() + " " + answer.body());
                    (known ? accepted : rejected).incrementAndGet(); handled++;
                }
            }
            cursor = Math.max(cursor, sequence);
        }
        var pending = client.pendingLookups(1);
        var l = Pattern.compile("\"lookupId\":\"([0-9a-f-]{36})\",\"requester\":\"[^\"]+\",\"account\":\"([^\"]+)\"").matcher(pending.body());
        while (l.find()) { client.answerLookup(l.group(1), customers.get(l.group(2))); lookups.incrementAndGet(); handled++; }
        return handled;
    }

    /** Pays a random known customer at {@code receiver}, after a name enquiry; returns the request id. */
    public UUID pay(String receiver, String receiverAccount, String receiverName, BigDecimal amount) throws Exception {
        var from = customers.entrySet().iterator().next();
        var credit = Iso.credit(client.participant(), receiver, amount, from.getValue(), from.getKey(), receiverName, receiverAccount);
        return client.submit("pacs.008", credit.envelope()).requestId();
    }

    /** Looks up a name at another institution (Confirmation of Payee); null when not found within the wait. */
    public String confirmPayee(String receiver, String account) throws Exception {
        var ask = client.nameEnquiry(receiver, account);
        if (ask.status() >= 300) throw new IllegalStateException("name enquiry refused: " + ask.body());
        for (int i = 0; i < 10; i++) {
            var status = client.nameEnquiryStatus(ask.requestId(), 3);
            if (status.body().contains("\"FOUND\"")) return status.field("name");
            if (status.body().contains("NOT_FOUND")) return null;
        }
        return null;
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) { System.err.println("Usage: SyntheticBank BUNDLE_DIR [PAYMENTS_PER_MINUTE [RECEIVER...]]"); System.exit(2); }
        var client = new IpnClient(IpnClient.Config.fromBundle(Path.of(args[0])));
        var bank = new SyntheticBank(client, 500, client.participant().hashCode());
        int perMinute = args.length > 1 ? Integer.parseInt(args[1]) : 0;
        List<String> receivers = new ArrayList<>(List.of(args).subList(Math.min(2, args.length), args.length));
        var random = new Random();
        System.out.println("synthetic bank " + client.participant() + " serving " + bank.customers().size() + " synthetic customers"
            + (perMinute > 0 ? ", sending " + perMinute + " payments a minute to " + receivers : ""));
        long nextPayment = System.nanoTime();
        long lastReported = 0;
        long lastErrorLog = 0;
        long retryDelay = 1000;
        while (true) {
            try {
                int handled = bank.serveOnce();
                if (perMinute > 0 && !receivers.isEmpty() && System.nanoTime() >= nextPayment) {
                    String to = receivers.get(random.nextInt(receivers.size()));
                    String account = String.format("%s-%06d", to.replace("SBX-", ""), 1 + random.nextInt(500));
                    String name = bank.confirmPayee(to, account);
                    if (name != null) bank.pay(to, account, name, BigDecimal.valueOf(100 + random.nextInt(500_000), 2));
                    nextPayment = System.nanoTime() + Duration.ofMinutes(1).toNanos() / perMinute;
                }
                retryDelay = 1000;
                if (handled == 0) Thread.sleep(100);
            } catch (Exception e) {
                long now = System.nanoTime();
                if (lastErrorLog == 0 || now - lastErrorLog >= Duration.ofSeconds(30).toNanos()) {
                    System.err.println("synthetic bank " + client.participant() + ": " + e.getMessage());
                    lastErrorLog = now;
                }
                Thread.sleep(retryDelay);
                retryDelay = Math.min(10000, retryDelay * 2);
            }
            long total = bank.accepted() + bank.rejected() + bank.lookups();
            if (total - lastReported >= 100) {
                System.out.println("accepted " + bank.accepted() + ", rejected " + bank.rejected() + ", lookups answered " + bank.lookups());
                lastReported = total;
            }
        }
    }
    static String utf8(byte[] b) { return new String(b, StandardCharsets.UTF_8); }
}
