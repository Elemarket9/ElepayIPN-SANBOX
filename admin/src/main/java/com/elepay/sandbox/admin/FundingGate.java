package com.elepay.sandbox.admin;

import com.elepay.ipn.kernel.RuntimeMode;
import com.elepay.ipn.proof.FundingInstruction;
import com.elepay.ipn.proof.SettlementStatement;
import com.elepay.ipn.proof.TrustAnchor;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;

/**
 * SANDBOX ONLY. The authenticated issuance step the deployment gates require: verify BOTH settlement-agent signatures
 * and the scheme-authority attestation before anything reaches the database. The engine's {@code ipn_apply_funding}
 * stores what it is given and leaves verification to the outside witness; this gate refuses a forged line up front,
 * so the witness alarm is a second line of defence rather than the first. The GH₵5 billion ceiling is still enforced
 * by the database trigger in the same transaction.
 *
 * <pre>
 * apply INSTRUCTION_FILE      verify, check the target is an onboarded, unrevoked institution, apply
 * record-statement LINE_FILE  verify a settlement-account statement, record it for the witness
 * </pre>
 * Environment: as {@link SandboxAdmin} (owner login), plus SANDBOX_ANCHOR_KEY_ID, SANDBOX_ANCHOR_PQ, SANDBOX_ANCHOR_EC
 * (the sandbox scheme authority's public keys, pinned).
 */
public final class FundingGate {
    private FundingGate() {}
    public static void main(String[] args) throws Exception {
        if (!RuntimeMode.isProduction() || !SandboxAdmin.NETWORK.equals(System.getenv("IPN_NETWORK_ID")))
            throw new IllegalStateException("run with IPN_ENV=production and IPN_NETWORK_ID=" + SandboxAdmin.NETWORK);
        if (args.length != 2) { System.err.println("Usage: apply INSTRUCTION_FILE | record-statement LINE_FILE"); System.exit(2); }
        String line = Files.readString(Path.of(args[1])).strip();
        switch (args[0]) {
            case "apply" -> System.out.println("applied " + apply(SandboxAdmin.owner(), anchor(), line));
            case "record-statement" -> System.out.println("recorded " + recordStatement(SandboxAdmin.owner(), anchor(), line));
            default -> { System.err.println("Usage: apply | record-statement"); System.exit(2); }
        }
    }
    static TrustAnchor anchor() throws Exception {
        return TrustAnchor.load(SandboxAdmin.required("SANDBOX_ANCHOR_KEY_ID"), Path.of(SandboxAdmin.required("SANDBOX_ANCHOR_PQ")), Path.of(SandboxAdmin.required("SANDBOX_ANCHOR_EC")));
    }

    public static String apply(Connection owner, TrustAnchor anchor, String line) throws Exception {
        var instruction = FundingInstruction.decode(line);
        String why = instruction.verify(anchor);
        if (why != null) throw new SecurityException("funding refused before the database: " + why);
        try (owner) {
            owner.setAutoCommit(false);
            try {
                try (var p = owner.prepareStatement("SELECT 1 FROM sandbox.institutions WHERE participant=? AND access_revoked_at IS NULL FOR SHARE")) {
                    p.setString(1, instruction.participant());
                    try (var r = p.executeQuery()) { if (!r.next()) throw new SecurityException("funding refused: not an onboarded, active sandbox institution"); }
                }
                String id;
                try (var p = owner.prepareStatement("SELECT public.ipn_apply_funding(?)")) {
                    p.setString(1, line);
                    try (var r = p.executeQuery()) { r.next(); id = r.getString(1); }
                }
                try (var p = owner.prepareStatement("INSERT INTO sandbox.access_events(action,participant,detail) VALUES('FUNDING',?,?)")) {
                    p.setString(1, instruction.participant()); p.setString(2, instruction.direction() + " " + instruction.amount().toPlainString() + " GHS, instruction " + id);
                    p.executeUpdate();
                }
                owner.commit();
                return id;
            } catch (SQLException | RuntimeException refused) { owner.rollback(); throw refused; }
        }
    }

    public static String recordStatement(Connection owner, TrustAnchor anchor, String line) throws Exception {
        var statement = SettlementStatement.decode(line);
        String why = statement.verify(anchor);
        if (why != null) throw new SecurityException("statement refused before the database: " + why);
        try (owner; var p = owner.prepareStatement("SELECT public.ipn_record_settlement_statement(?)")) {
            p.setString(1, line);
            try (var r = p.executeQuery()) { r.next(); return r.getString(1); }
        }
    }
}
