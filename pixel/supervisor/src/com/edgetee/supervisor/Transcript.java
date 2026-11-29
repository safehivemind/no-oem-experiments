package com.edgetee.supervisor;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * Tamper-evident capture log.
 *
 * Every entry — frame OR gap — extends one hash chain, so nothing can be removed or
 * reordered without breaking it. Gaps are first-class entries carrying WHO asked for
 * them, which is what keeps a consent-based capture honest: the companion app can stop
 * the recording, but it cannot hide that it did.
 */
public final class Transcript {

    public static final String DOMAIN = "edgetee-capture-v1";
    /** Distinct from DOMAIN and from the gate's, so no signature can be read as another. */
    public static final String HEAD_DOMAIN = "edgetee-capture-head-v1";

    private final List<String> lines = new ArrayList<>();
    private final String sessionId;
    private byte[] head;

    public Transcript(String sessionId, long startMillis) throws Exception {
        this.sessionId = sessionId;
        head = MessageDigest.getInstance("SHA-256").digest(
            new Canon().field(DOMAIN).field(sessionId).field(startMillis).bytes());
        lines.add("{\"type\":\"start\",\"session\":\"" + sessionId + "\",\"t\":" + startMillis
                + ",\"head\":\"" + AppHash.hex(head) + "\"}");
    }

    /**
     * One captured frame, bound to what the OS saw at that instant. `overlays` is a
     * count of apps ABLE to draw over the screen, not a detection that one did.
     */
    public void frame(long t, byte[] pixels, String foreground, int overlays,
                      String accessibility, String signer, String source) throws Exception {
        extend(new Canon().field("frame").field(t).field(pixels)
                .field(foreground).field(overlays).field(accessibility)
                .field(signer).field(source));
        lines.add("{\"type\":\"frame\",\"t\":" + t
                + ",\"sha256\":\"" + AppHash.hex(sha(pixels)) + "\""
                + ",\"foreground\":\"" + foreground + "\""
                + ",\"overlay_capable\":" + overlays
                + ",\"accessibility\":\"" + accessibility + "\""
                + ",\"signer\":\"" + signer + "\""
                + ",\"source\":\"" + source + "\""
                + ",\"head\":\"" + AppHash.hex(head) + "\"}");
    }

    /**
     * What the agent DID, recorded before the frames that show its effect. Interleaving
     * actions and observations in one chain is what makes the record self-contained:
     * a reader sees the agent's intent and then the screen that resulted, in order,
     * with no opportunity to have reordered or dropped either.
     */
    public void action(long t, String appHash, String verb, String detail) throws Exception {
        extend(new Canon().field("action").field(t).field(appHash).field(verb).field(detail));
        lines.add("{\"type\":\"action\",\"t\":" + t + ",\"by\":\"" + appHash + "\""
                + ",\"verb\":\"" + verb + "\",\"detail\":\"" + detail + "\""
                + ",\"head\":\"" + AppHash.hex(head) + "\"}");
    }

    /**
     * A frame arrived, but it carried no visible content — the signature of a FLAG_SECURE
     * window, which renders solid black into a non-secure virtual display.
     *
     * Recorded as its own kind rather than as a frame, because chaining and SIGNING a
     * black image as if it were observed content would put a hardware signature over a
     * false claim about what the screen showed. We cannot ask the OS whether FLAG_SECURE
     * was set, so this is a heuristic — but it degrades to "we saw nothing", never to a
     * confident lie.
     */
    public void blind(long t, String foreground, String why) throws Exception {
        extend(new Canon().field("blind").field(t).field(foreground).field(why));
        lines.add("{\"type\":\"blind\",\"t\":" + t
                + ",\"foreground\":\"" + foreground + "\",\"why\":\"" + why + "\""
                + ",\"head\":\"" + AppHash.hex(head) + "\"}");
    }

    /** An interval where nothing was observed, and who caused it. */
    public void gap(long t, String reason, String requestedByAppHash) throws Exception {
        extend(new Canon().field("gap").field(t).field(reason).field(requestedByAppHash));
        lines.add("{\"type\":\"gap\",\"t\":" + t + ",\"reason\":\"" + reason + "\""
                + ",\"requested_by\":\"" + requestedByAppHash + "\""
                + ",\"head\":\"" + AppHash.hex(head) + "\"}");
    }

    private void extend(Canon entry) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        head = md.digest(new Canon().field(head).field(entry.bytes()).bytes());
    }

    private static byte[] sha(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    public byte[] head() { return head; }

    public String session() { return sessionId; }

    /**
     * The bytes the node key signs over a finished capture: length-prefixed, so no two
     * distinct (session, challenge, head) triples encode the same, and under its own
     * domain so a capture-head signature can never be replayed as an app-gating one.
     *
     * The challenge is chosen by whoever wants the recording checked. The signing key is
     * StrongBox-resident and non-exportable — which the exported attestation chain is
     * what proves — so a signature covering a challenge the verifier picked cannot
     * predate the picking. That is the only freshness in the record.
     */
    public byte[] headMessage(String challenge) {
        return new Canon().field(HEAD_DOMAIN).field(sessionId).field(challenge)
                .field(head).bytes();
    }

    public String toJson() {
        StringBuilder sb = new StringBuilder("{\"domain\":\"" + DOMAIN + "\",\"entries\":[");
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) sb.append(",\n");
            sb.append(lines.get(i));
        }
        return sb.append("]}").toString();
    }
}
