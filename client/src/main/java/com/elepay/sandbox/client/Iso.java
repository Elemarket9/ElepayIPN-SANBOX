package com.elepay.sandbox.client;

import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.util.UUID;
import java.util.regex.Pattern;

/** Builds and reads the ISO 20022 messages the sandbox profile accepts (see the engine's docs/ISO20022_PROFILE.md). */
public final class Iso {
    private Iso() {}
    /** The identifiers a receiver quotes back when it accepts or rejects a credit. */
    public record Credit(String msgId, String endToEnd, String txId, UUID uetr, String sender, String receiver, BigDecimal amount,
                         String creditorAccount, byte[] envelope) {}

    /** pacs.008 customer credit transfer from {@code sender} to {@code receiver}. */
    public static Credit credit(String sender, String receiver, BigDecimal amount, String debtorName, String debtorAccount,
                                String creditorName, String creditorAccount) {
        Instant now = Instant.now(); String id = UUID.randomUUID().toString().replace("-", "");
        String msg = "SBX" + id.substring(0, 20), end = "END" + id.substring(0, 12), tx = "TX" + id.substring(12, 24);
        UUID uetr = UUID.randomUUID(); String amt = amount.setScale(2, java.math.RoundingMode.UNNECESSARY).toPlainString();
        String day = now.atZone(ZoneId.of("Africa/Accra")).toLocalDate().toString();
        String xml = doc(IsoProfile.CREDIT, "FIToFICstmrCdtTrf", "<GrpHdr><MsgId>" + msg + "</MsgId><CreDtTm>" + now + "</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>" + amt
            + "</CtrlSum><TtlIntrBkSttlmAmt Ccy=\"GHS\">" + amt + "</TtlIntrBkSttlmAmt><IntrBkSttlmDt>" + day + "</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
            + agent("InstgAgt", sender) + agent("InstdAgt", receiver) + "</GrpHdr><CdtTrfTxInf><PmtId><EndToEndId>" + end + "</EndToEndId><TxId>" + tx + "</TxId><UETR>" + uetr
            + "</UETR></PmtId><IntrBkSttlmAmt Ccy=\"GHS\">" + amt + "</IntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr><Dbtr><Nm>" + text(debtorName) + "</Nm></Dbtr><DbtrAcct><Id><Othr><Id>"
            + text(debtorAccount) + "</Id></Othr></Id></DbtrAcct>" + agent("DbtrAgt", sender) + agent("CdtrAgt", receiver) + "<Cdtr><Nm>" + text(creditorName) + "</Nm></Cdtr><CdtrAcct><Id><Othr><Id>"
            + text(creditorAccount) + "</Id></Othr></Id></CdtrAcct></CdtTrfTxInf><SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\"><Channel>DIGITAL</Channel><PayeeAddedAt>UNKNOWN</PayeeAddedAt></CustomerSecurity></Envlp></SplmtryData>");
        byte[] envelope = IsoEnvelope.pack(IsoEnvelope.header(sender, receiver, IsoProfile.CREDIT, msg, now), xml.getBytes(StandardCharsets.UTF_8));
        return new Credit(msg, end, tx, uetr, sender, receiver, amount, creditorAccount, envelope);
    }

    /** Reads a delivered pacs.008 envelope (from /v1/delivery) back into the identifiers needed to answer it. */
    public static Credit readCredit(byte[] envelope) {
        String xml = new String(IsoEnvelope.unpack(envelope).document(), StandardCharsets.UTF_8);
        return new Credit(tag(xml, "MsgId"), tag(xml, "EndToEndId"), tag(xml, "TxId"), UUID.fromString(tag(xml, "UETR")),
            member(xml, "InstgAgt"), member(xml, "InstdAgt"), new BigDecimal(tag(xml, "IntrBkSttlmAmt")), creditorAccount(xml), envelope);
    }

    /** pacs.002 from the receiver: ACSP accepts; RJCT with an ISO reason (for example AC01 unknown account) rejects. */
    public static byte[] answer(String receiver, Credit credit, boolean accept, String reason) {
        Instant now = Instant.now(); String msg = "SBXS" + UUID.randomUUID().toString().replace("-", "").substring(0, 20);
        String status = accept ? "<TxSts>ACSP</TxSts>" : "<TxSts>RJCT</TxSts><StsRsnInf><Rsn><Cd>" + text(reason) + "</Cd></Rsn></StsRsnInf>";
        String xml = doc(IsoProfile.STATUS, "FIToFIPmtStsRpt", "<GrpHdr><MsgId>" + msg + "</MsgId><CreDtTm>" + now + "</CreDtTm>" + agent("InstgAgt", receiver) + agent("InstdAgt", IsoProfile.SWITCH)
            + "</GrpHdr><TxInfAndSts><OrgnlGrpInf><OrgnlMsgId>" + credit.msgId() + "</OrgnlMsgId><OrgnlMsgNmId>" + IsoProfile.CREDIT + "</OrgnlMsgNmId></OrgnlGrpInf><OrgnlEndToEndId>"
            + credit.endToEnd() + "</OrgnlEndToEndId><OrgnlTxId>" + credit.txId() + "</OrgnlTxId><OrgnlUETR>" + credit.uetr() + "</OrgnlUETR>" + status + "</TxInfAndSts>");
        return IsoEnvelope.pack(IsoEnvelope.header(receiver, IsoProfile.SWITCH, IsoProfile.STATUS, msg, now), xml.getBytes(StandardCharsets.UTF_8));
    }

    static String doc(String version, String root, String payload) {
        return "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:" + version + "\"><" + root + ">" + payload + "</" + root + "></Document>";
    }
    static String agent(String role, String actor) { return "<" + role + "><FinInstnId><ClrSysMmbId><MmbId>" + actor + "</MmbId></ClrSysMmbId></FinInstnId></" + role + ">"; }
    private static String text(String s) {
        if (s == null || s.isEmpty() || s.length() > 140 || !s.matches("[\\p{L}\\p{N} .,'/()&-]+")) throw new IllegalArgumentException("unsupported text: " + s);
        return s.replace("&", "&amp;").replace("'", "&apos;");
    }
    private static String tag(String xml, String name) {
        var m = Pattern.compile("<" + name + "(?: [^>]*)?>([^<]+)</" + name + ">").matcher(xml);
        if (!m.find()) throw new IllegalArgumentException("missing " + name);
        return m.group(1);
    }
    private static String member(String xml, String role) {
        var m = Pattern.compile("<" + role + "><FinInstnId><ClrSysMmbId><MmbId>([^<]+)</MmbId>").matcher(xml);
        if (!m.find()) throw new IllegalArgumentException("missing " + role);
        return m.group(1);
    }
    private static String creditorAccount(String xml) {
        var m = Pattern.compile("<CdtrAcct><Id><Othr><Id>([^<]+)</Id>").matcher(xml);
        if (!m.find()) throw new IllegalArgumentException("missing creditor account");
        return m.group(1);
    }
}
