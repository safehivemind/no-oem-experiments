package com.edgetee.supervisor;

import android.app.Service;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.IBinder;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import org.json.JSONObject;

/** Untrusted byte relay on phone loopback. ADB forward or an on-device client
 * can carry requests; every security decision remains in measured code. */
public final class PeerTransportService extends Service {
    static final int PORT = 18741;
    private volatile ServerSocket listener;
    private final Map<String, PixelPeerExchange.Prepared> pending = new HashMap<>();
    private final Map<String, String> sessions = new HashMap<>();
    private final Map<String, PixelPeerExchange.Accepted> accepted = new HashMap<>();
    private final SecureRandom random = new SecureRandom();

    @Override public void onCreate() {
        super.onCreate();
        ApplicationInfo ai = getApplicationInfo();
        if (BuildFlags.REQUIRE_SYSTEM_INSTALL && ((ai.flags
                & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
                || !ai.sourceDir.startsWith("/system/"))) {
            stopSelf();
            throw new SecurityException("peer transport requires measured system install");
        }
        new Thread(this::serve, "no-oem-peer-loopback").start();
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        return START_STICKY;
    }

    @Override public IBinder onBind(Intent intent) { return null; }

    @Override public void onDestroy() {
        try { if (listener != null) listener.close(); } catch (Exception ignored) { }
        pending.clear();
        sessions.clear();
        accepted.clear();
        super.onDestroy();
    }

    private void serve() {
        try (ServerSocket server = new ServerSocket(PORT, 8,
                InetAddress.getByName("127.0.0.1"))) {
            listener = server;
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    socket.setSoTimeout(240_000);
                    BufferedReader in = new BufferedReader(new InputStreamReader(
                            socket.getInputStream(), StandardCharsets.UTF_8));
                    BufferedWriter out = new BufferedWriter(new OutputStreamWriter(
                            socket.getOutputStream(), StandardCharsets.UTF_8));
                    String line = in.readLine();
                    JSONObject response;
                    try {
                        if (line == null || line.length() > 65536)
                            throw new SecurityException("oversize or missing peer request");
                        response = handle(new JSONObject(line));
                        response.put("ok", true);
                    } catch (Exception error) {
                        response = new JSONObject();
                        response.put("ok", false);
                        response.put("error", error.getClass().getSimpleName() + ": "
                                + String.valueOf(error.getMessage()));
                    }
                    out.write(response.toString()); out.newLine(); out.flush();
                } catch (Exception ignored) {
                    // A dropped relay connection has no effect on admitted state.
                }
            }
        } catch (Exception error) {
            stopSelf();
        }
    }

    private JSONObject handle(JSONObject request) throws Exception {
        String operation = request.getString("op");
        JSONObject result = new JSONObject();
        if ("admission_prepare".equals(operation)) {
            int action = request.getInt("action");
            PixelAdmissionFlow.Prepared prepared = action <= 1
                    ? PixelAdmissionFlow.prepare(this, request.getString("owner"),
                            request.getString("member_signer"), request.getString("nonce"), action)
                    : PixelAdmissionFlow.prepareScope(this, request.getString("owner"),
                            request.getString("member_signer"), request.getString("nonce"),
                            action, bytes(request, "scope", 32));
            byte[] encoded;
            try (FileInputStream in = new FileInputStream(prepared.file)) {
                encoded = new byte[(int) prepared.file.length()];
                if (encoded.length > 131072)
                    throw new SecurityException("admission export too large");
                int offset = 0;
                while (offset < encoded.length) {
                    int n = in.read(encoded, offset, encoded.length - offset);
                    if (n < 0) throw new SecurityException("admission export truncated");
                    offset += n;
                }
            }
            return result.put("path", prepared.file.getAbsolutePath())
                    .put("export", new JSONObject(new String(encoded, StandardCharsets.UTF_8)));
        }
        if ("admission_confirm".equals(operation)) {
            return result.put("member", hex(SupervisorService.confirmProcessPeerAdmission(this)));
        }
        if ("bootstrap_confirm".equals(operation)) {
            byte[] scope = bytes(request, "scope", 32);
            byte[] context = bytes(request, "context", 32);
            PixelAdmissionFlow.confirmBootstrap(this,
                    scope, context);
            return result.put("stored_in_process", true)
                    .put("scope", hex(scope)).put("context", hex(context));
        }
        if ("prepare".equals(operation) || "peer/prepare".equals(operation)) {
            prunePending();
            if (pending.size() >= 128) throw new SecurityException("too many pending sessions");
            byte[] member = ProcessPeerKey.admittedMember();
            PixelPeerExchange.Prepared p = PixelPeerExchange.prepare(this);
            String challenge = hex(p.challenge);
            byte[] handle = new byte[32];
            String sessionId;
            do { random.nextBytes(handle); sessionId = hex(handle); }
            while (sessions.containsKey(sessionId));
            pending.put(challenge, p);
            sessions.put(sessionId, challenge);
            return result.put("session_id", sessionId)
                    .put("challenge", challenge)
                    .put("ephemeral", hex(p.ephemeralPoint))
                    .put("member", hex(member));
        }
        if ("propose".equals(operation) || "peer/propose".equals(operation)) {
            byte[] transcript = bytes(request, "transcript", 520);
            PixelProtocolV1.Transcript t = PixelProtocolV1.decode(transcript);
            PixelPeerExchange.Prepared p = requireSession(request.getString("session_id"),
                    t.senderChallenge);
            byte[] signature = PixelPeerExchange.propose(this, p, transcript,
                    bytes(request, "peer_public_key", 0), ProcessPeerKey.admittedMember());
            return result.put("transcript_hash", hex(PixelProtocolV1.transcriptHash(t)))
                    .put("signature", hex(signature));
        }
        if ("accept".equals(operation) || "peer/accept".equals(operation)) {
            if (accepted.size() >= 128) throw new SecurityException("too many accepted sessions");
            byte[] transcript = bytes(request, "transcript", 520);
            PixelProtocolV1.Transcript t = PixelProtocolV1.decode(transcript);
            PixelPeerExchange.Prepared p = requireSession(request.getString("session_id"),
                    t.recipientChallenge);
            PixelPeerExchange.Accepted a = PixelPeerExchange.accept(this, p, transcript,
                    bytes(request, "peer_signature", 0),
                    bytes(request, "peer_public_key", 0),
                    ProcessPeerKey.admittedMember(), PixelProtocolV1.PIXEL_CATEGORY);
            String id = hex(PixelProtocolV1.transcriptHash(t));
            accepted.put(id, a);
            pending.remove(hex(t.recipientChallenge));
            sessions.remove(request.getString("session_id"));
            return result.put("transcript_hash", id)
                    .put("signature", hex(a.recipientTranscriptSignature))
                    .put("acceptance_signature", hex(a.recipientReceiptSignature));
        }
        if ("release".equals(operation) || "scope/transfer".equals(operation)) {
            byte[] transcript = bytes(request, "transcript", 520);
            PixelProtocolV1.Transcript t = PixelProtocolV1.decode(transcript);
            PixelPeerExchange.Prepared p = pending.get(hex(t.senderChallenge));
            PixelPeerExchange.Released parcel = PixelPeerExchange.releaseScopeSeed(this, p, transcript,
                    bytes(request, "acceptance_signature", 0));
            pending.remove(hex(t.senderChallenge));
            sessions.values().removeIf(challenge -> challenge.equals(hex(t.senderChallenge)));
            return result.put("envelope", hex(parcel.envelope))
                    .put("digest", hex(parcel.digest))
                    .put("parcel_signature", hex(parcel.parcelSignature));
        }
        if ("receive".equals(operation) || "scope/receive".equals(operation)) {
            byte[] transcript = bytes(request, "transcript", 520);
            PixelProtocolV1.Transcript t = PixelProtocolV1.decode(transcript);
            String id = hex(PixelProtocolV1.transcriptHash(t));
            PixelPeerExchange.Accepted a = accepted.get(id);
            byte[] digest = PixelPeerExchange.receiveScopeSeed(this, a, transcript,
                    bytes(request, "envelope", 60),
                    bytes(request, "parcel_signature", 0));
            accepted.remove(id);
            return result.put("transcript_hash", id).put("stored_in_process", true)
                    .put("envelope_digest", hex(digest));
        }
        if ("graffiti/sign".equals(operation)) {
            byte[] suffix = bytes(request, "suffix_hex", 0);
            if (suffix.length > 256)
                throw new SecurityException("graffiti suffix too long");
            ProcessScopeSeeds.GraffitiSignatures signatures =
                    ProcessScopeSeeds.signBoth(this, suffix);
            return result.put("raw", hex(signatures.raw))
                    .put("category_signature", hex(signatures.categorySignature))
                    .put("overall_signature", hex(signatures.overallSignature));
        }
        throw new SecurityException("unknown peer operation");
    }

    private PixelPeerExchange.Prepared requirePending(byte[] challenge) {
        PixelPeerExchange.Prepared p = pending.get(hex(challenge));
        if (p == null) throw new SecurityException("pending peer challenge unavailable");
        return p;
    }

    private PixelPeerExchange.Prepared requireSession(String sessionId, byte[] challenge) {
        String expected = sessions.get(sessionId);
        if (expected == null || !expected.equals(hex(challenge)))
            throw new SecurityException("session handle differs from local challenge");
        return requirePending(challenge);
    }

    private void prunePending() {
        pending.entrySet().removeIf(entry -> !PeerChallengeStore.get(this).isPending(
                entry.getValue().challenge, entry.getValue().ephemeralPoint));
        sessions.values().removeIf(challenge -> !pending.containsKey(challenge));
    }

    private static byte[] bytes(JSONObject object, String name, int length) throws Exception {
        String value = object.getString(name);
        if (!value.matches("0x(?:[0-9a-fA-F]{2})+"))
            throw new SecurityException("invalid hex field " + name);
        byte[] decoded = PixelProtocolV1.hex(value.substring(2));
        if ((length != 0 && decoded.length != length) || decoded.length > 1024)
            throw new SecurityException("wrong field length " + name);
        return decoded;
    }

    private static String hex(byte[] raw) { return "0x" + PixelProtocolV1.toHex(raw); }
}
