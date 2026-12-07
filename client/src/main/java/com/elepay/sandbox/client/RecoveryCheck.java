package com.elepay.sandbox.client;

import java.io.BufferedWriter;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Recovery drill driver for the security evaluation pack.
 *
 * RecoveryCheck load   SENDER_BUNDLE RECEIVER_BUNDLE COUNT ACK_FILE
 *   sends COUNT 1.00 GHS payments while the receiver's core banking answers them. Each payment the gateway acknowledged
 *   (2xx) is appended to ACK_FILE and flushed before the next is sent, so a crash at any moment leaves an exact record.
 *   Network errors are counted and tolerated: the drill kills the network underneath this process.
 *
 * RecoveryCheck verify SENDER_BUNDLE RECEIVER_BUNDLE ACK_FILE EXPECTED_TOTAL TIMEOUT_SECONDS
 *   after recovery, serves the receiver until every acknowledged payment has a final outcome in the sender's event
 *   stream, then checks no hold is left and that both institutions together still hold exactly EXPECTED_TOTAL.
 */
public final class RecoveryCheck {
    private RecoveryCheck() {}

    public static void main(String[] args) throws Exception {
        var a = new IpnClient(IpnClient.Config.fromBundle(Path.of(args[1])));
        var b = new IpnClient(IpnClient.Config.fromBundle(Path.of(args[2])));
        var bank = new SyntheticBank(b, 20, 5);
        var serving = Thread.ofVirtual().start(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                try { bank.serveOnce(); Thread.sleep(50); } catch (InterruptedException e) { return; }
                catch (Exception e) { System.err.println("receiver bank (will retry): " + e); sleepQuietly(); }
            }
        });
        try {
            switch (args[0]) {
                case "load" -> load(a, b, bank, Integer.parseInt(args[3]), Path.of(args[4]));
                case "verify" -> verify(a, b, Path.of(args[3]), new BigDecimal(args[4]), Duration.ofSeconds(Long.parseLong(args[5])));
                default -> throw new IllegalArgumentException(args[0]);
            }
        } finally { serving.interrupt(); }
    }

    static void load(IpnClient a, IpnClient b, SyntheticBank bank, int count, Path ackFile) throws Exception {
        var account = bank.customers().keySet().iterator().next(); var name = bank.customers().get(account);
        int acked = 0, errors = 0;
        try (BufferedWriter out = Files.newBufferedWriter(ackFile, StandardCharsets.US_ASCII, StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            for (int i = 0; i < count; i++) {
                var credit = Iso.credit(a.participant(), b.participant(), BigDecimal.ONE, "Drill Payer", "DRILL-1", name, account);
                try {
                    var r = a.submit("pacs.008", credit.envelope());
                    if (r.status() < 300) { out.write(credit.uetr().toString()); out.newLine(); out.flush(); acked++; }
                } catch (Exception e) { if (errors++ < 5) System.err.println("send failed: " + e); sleepQuietly(); }
            }
        }
        System.out.println("load: " + acked + " acknowledged, " + errors + " network errors");
    }

    static void verify(IpnClient a, IpnClient b, Path ackFile, BigDecimal expectedTotal, Duration timeout) throws Exception {
        Set<UUID> acked = new HashSet<>();
        for (String line : Files.readAllLines(ackFile)) if (!line.isBlank()) acked.add(UUID.fromString(line.strip()));
        Map<UUID, String> outcome = new HashMap<>();
        var p = Pattern.compile("\"transferId\":\"([0-9a-f-]{36})\",\"kind\":\"(TRANSFER_SETTLED|TRANSFER_REJECTED)\"");
        Instant end = Instant.now().plus(timeout); long cursor = 0;
        while (!outcome.keySet().containsAll(acked) && Instant.now().isBefore(end)) {
            var page = a.events(cursor);
            p.matcher(page.body()).results().forEach(m -> outcome.put(UUID.fromString(m.group(1)), m.group(2)));
            String next = page.field("nextCursor");
            if (next != null && Long.parseLong(next) > cursor) cursor = Long.parseLong(next); else Thread.sleep(250);
        }
        long missing = acked.stream().filter(u -> !outcome.containsKey(u)).count();
        long settled = acked.stream().filter(u -> "TRANSFER_SETTLED".equals(outcome.get(u))).count();
        check(missing == 0, missing + " acknowledged payments have no final outcome after recovery");
        System.out.println("PASS: all " + acked.size() + " payments acknowledged before the crash reached a final outcome (" + settled + " settled, "
            + (acked.size() - settled) + " rejected); none lost");

        Instant holdsEnd = Instant.now().plusSeconds(60); BigDecimal reservedA, reservedB;
        do {
            reservedA = new BigDecimal(a.liquidity().field("reserved")); reservedB = new BigDecimal(b.liquidity().field("reserved"));
            if (reservedA.signum() == 0 && reservedB.signum() == 0) break;
            Thread.sleep(500);
        } while (Instant.now().isBefore(holdsEnd));
        check(reservedA.signum() == 0 && reservedB.signum() == 0, "holds left after recovery: " + reservedA + " / " + reservedB);
        BigDecimal total = new BigDecimal(a.liquidity().field("available")).add(new BigDecimal(b.liquidity().field("available")));
        check(total.compareTo(expectedTotal) == 0, "money not conserved: " + total + " held, " + expectedTotal + " funded");
        System.out.println("PASS: no hold left and both institutions together still hold exactly " + expectedTotal + " GHS");
    }

    private static void sleepQuietly() { try { Thread.sleep(200); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }
    private static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); }
}
