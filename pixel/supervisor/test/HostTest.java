import com.edgetee.supervisor.AppHash;
import com.edgetee.supervisor.Canon;
import com.edgetee.supervisor.ApplicationGraffitiSigner;
import com.edgetee.supervisor.ContentId;
import com.edgetee.supervisor.GraffitiMessage;
import com.edgetee.supervisor.PolicyRoute;
import com.edgetee.supervisor.PeerPolicyGate;
import com.edgetee.supervisor.PeerTranscriptGate;
import com.edgetee.supervisor.PeerProposalBinding;
import com.edgetee.supervisor.PeerImportGate;
import com.edgetee.supervisor.PeerSessionDeadline;
import com.edgetee.supervisor.PixelProtocolV1;
import com.edgetee.supervisor.Transcript;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Ring 1: the gate's logic, on the JVM. No device, no Android. */
public class HostTest {

    static int pass = 0, fail = 0;

    interface ThrowingAction { void run() throws Exception; }

    static boolean rejected(ThrowingAction action) {
        try { action.run(); return false; }
        catch (Exception expected) { return true; }
    }

    static byte[] filled(int width, int value) {
        byte[] bytes = new byte[width];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }

    static byte[] as32(java.math.BigInteger value) {
        byte[] raw = value.toByteArray(), bytes = new byte[32];
        System.arraycopy(raw, Math.max(0, raw.length - 32), bytes,
                Math.max(0, 32 - raw.length), Math.min(raw.length, 32));
        return bytes;
    }

    static void check(String name, boolean ok) {
        if (ok) { pass++; System.out.println("  PASS  " + name); }
        else    { fail++; System.out.println("  FAIL  " + name); }
    }

    static File tmp(String name, byte[] content) throws Exception {
        File d = new File(System.getProperty("java.io.tmpdir"), "edgetee-hosttest");
        d.mkdirs();
        File f = new File(d, name);
        try (FileOutputStream o = new FileOutputStream(f)) { o.write(content); }
        return f;
    }

    public static void main(String[] a) throws Exception {
        System.out.println("IPFS content address");
        check("CIDv1 raw SHA-256 matches the published hello vector",
              ContentId.rawCid("hello".getBytes("UTF-8")).equals(
                  "bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq"));
        check("one changed byte changes the CID",
              !ContentId.rawCid("hello".getBytes("UTF-8")).equals(
                  ContentId.rawCid("Hello".getBytes("UTF-8"))));
        check("RPC rehearsal route refuses a locked bootloader",
              !PolicyRoute.rpcRehearsalAllowed(true));
        check("RPC rehearsal route permits unlocked development",
              PolicyRoute.rpcRehearsalAllowed(false));
        System.out.println("Finalized peer signing gate");
        String module = "0x" + String.join("", Collections.nCopies(64, "a"));
        boolean rejectedUnverifiedPeer = false;
        try { PeerPolicyGate.require(true, false, false, true, module, 7, 1, 11155111, 30); }
        catch (SecurityException e) { rejectedUnverifiedPeer = true; }
        check("account proof alone cannot sign", rejectedUnverifiedPeer);
        boolean rejectedStale = false;
        try { PeerPolicyGate.require(true, true, true, true, module, 7, 1, 11155111, 1801); }
        catch (SecurityException e) { rejectedStale = true; }
        check("stale finalized policy cannot sign", rejectedStale);
        boolean rejectedEmptyModule = false;
        try { PeerPolicyGate.require(true, true, true, true,
                "0x" + String.join("", Collections.nCopies(64, "0")), 7, 1, 11155111, 30); }
        catch (SecurityException e) { rejectedEmptyModule = true; }
        check("empty module cannot sign", rejectedEmptyModule);
        PeerPolicyGate.require(true, true, true, true, module, 7, 1, 11155111, 30);
        check("complete finalized policy passes the gate", true);
        boolean wrongApplicationEpoch = false;
        try { PeerPolicyGate.require(true, true, true, true, module, 7, 2, 11155111, 30); }
        catch (SecurityException e) { wrongApplicationEpoch = true; }
        check("module epoch cannot change application key epoch", wrongApplicationEpoch);
        System.out.println("Public canary message boundary");
        byte[] suffix = "hi ☃".getBytes("UTF-8");
        byte[] graffiti = GraffitiMessage.fromUtf8Suffix(suffix);
        check("trusted constructor prepends exact ASCII prefix and preserves UTF-8 suffix",
              Arrays.equals(graffiti, "No-OEM Graffiti: hi ☃".getBytes("UTF-8")));
        check("raw unprefixed bytes are a canary counterexample",
              !GraffitiMessage.hasExactPrefix("hi ☃".getBytes("UTF-8")));
        check("one altered prefix byte is a canary counterexample",
              !GraffitiMessage.hasExactPrefix("No-OEM graffiti: hi".getBytes("UTF-8")));
        check("the prefix alone is valid",
              GraffitiMessage.hasExactPrefix(GraffitiMessage.fromUtf8Suffix(new byte[0])));
        boolean malformedRejected = false;
        try { GraffitiMessage.fromUtf8Suffix(new byte[] {(byte) 0xc3, (byte) 0x28}); }
        catch (java.nio.charset.CharacterCodingException e) { malformedRejected = true; }
        check("malformed UTF-8 suffix is rejected before signing", malformedRejected);
        byte[] selectedSuffix = "Pixel + SiLabs + dstack | Sepolia run b009f601 | 2026-09-24"
                .getBytes("UTF-8");
        byte[] selectedRaw = GraffitiMessage.fromUtf8Suffix(selectedSuffix);
        check("selected graffiti has exact published raw bytes",
              Arrays.equals(selectedRaw, "No-OEM Graffiti: Pixel + SiLabs + dstack | Sepolia run b009f601 | 2026-09-24"
                      .getBytes("UTF-8")));
        System.out.println("Category and overall graffiti signing");
        KeyPairGenerator p256 = KeyPairGenerator.getInstance("EC");
        p256.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair category = p256.generateKeyPair(), overall = p256.generateKeyPair();
        PeerPolicyGate.Permit permit = PeerPolicyGate.require(true, true, true,
                true, module, 7, 1, 11155111, 20);
        byte[] categoryScope = new byte[32];
        Arrays.fill(categoryScope, (byte) 0x55);
        ApplicationGraffitiSigner.Signatures signed = ApplicationGraffitiSigner.signBoth(
                permit, category.getPrivate(), overall.getPrivate(), categoryScope, suffix);
        check("category key signs DemoV1 v1 digest",
              PixelProtocolV1.verifyApplication(signed.categoryRaw, category.getPublic(),
                  signed.rawMessage, PixelProtocolV1.DEPLOYED_APPLICATION, categoryScope, 1));
        check("overall key signs same raw bytes under overall scope",
              PixelProtocolV1.verifyApplication(signed.overallRaw, overall.getPublic(),
                  signed.rawMessage, PixelProtocolV1.DEPLOYED_APPLICATION, new byte[32], 1));
        check("signatures use contract raw r32||s32", signed.categoryRaw.length == 64
              && signed.overallRaw.length == 64);
        check("category signature rejects overall scope",
              !PixelProtocolV1.verifyApplication(signed.categoryRaw, category.getPublic(),
                  signed.rawMessage, PixelProtocolV1.DEPLOYED_APPLICATION, new byte[32], 1));
        check("signature records fixed v1 epoch", signed.policyEpoch == 1);
        ApplicationGraffitiSigner.Signatures selected = ApplicationGraffitiSigner.signBoth(
                permit, category.getPrivate(), overall.getPrivate(), categoryScope, selectedSuffix);
        check("selected graffiti is signed identically under both scopes",
              Arrays.equals(selected.rawMessage, selectedRaw)
              && PixelProtocolV1.verifyApplication(selected.categoryRaw, category.getPublic(),
                  selectedRaw, PixelProtocolV1.DEPLOYED_APPLICATION, categoryScope, 1)
              && PixelProtocolV1.verifyApplication(selected.overallRaw, overall.getPublic(),
                  selectedRaw, PixelProtocolV1.DEPLOYED_APPLICATION, new byte[32], 1));
        boolean noPermit = false;
        try { ApplicationGraffitiSigner.signBoth(null, category.getPrivate(), overall.getPrivate(), categoryScope, suffix); }
        catch (SecurityException e) { noPermit = true; }
        check("scope signing refuses absent peer-policy permit", noPermit);
        boolean noOverall = false;
        try { ApplicationGraffitiSigner.signBoth(permit, category.getPrivate(), null, categoryScope, suffix); }
        catch (SecurityException e) { noOverall = true; }
        check("scope signing refuses absent overall key", noOverall);
        System.out.println("Directed peer decision");
        PixelProtocolV1.Transcript peer = new PixelProtocolV1.Transcript();
        peer.chainId = PixelProtocolV1.CHAIN_ID;
        peer.application = PixelProtocolV1.DEPLOYED_APPLICATION.clone();
        peer.runId = PixelProtocolV1.DEPLOYED_RUN_ID.clone();
        peer.senderMember = filled(32, 0x22);
        peer.recipientMember = filled(32, 0x33);
        peer.senderCategory = filled(32, 0x44);
        peer.recipientCategory = filled(32, 0x44);
        peer.senderChallenge = filled(32, 0x55);
        peer.recipientChallenge = filled(32, 0x66);
        peer.senderEphemeral = PixelProtocolV1.scopePublicPoint(p256.generateKeyPair().getPrivate());
        peer.recipientEphemeral = PixelProtocolV1.scopePublicPoint(p256.generateKeyPair().getPrivate());
        peer.policyBlockHash = filled(32, 0x77);
        peer.policyBlockNumber = 11761596;
        peer.scope = peer.senderCategory.clone();
        peer.epoch = 1;
        peer.expiry = 1900000000;
        peer.action = 2;
        byte[] parcelZero = new byte[60];
        check("Receipt digest is the shared SHA-256 60-byte vector",
              PixelProtocolV1.toHex(PixelProtocolV1.envelopeDigest(parcelZero)).equals(
                  "5dcc1b5872dd9ff1c234501f1fefda01f664164e1583c3e1bb3dbea47588ab31"));
        check("short transfer envelope cannot be hashed as a Receipt",
              rejected(() -> PixelProtocolV1.envelopeDigest(new byte[59])));
        PeerProposalBinding proposal = new PeerProposalBinding();
        byte[] proposalHash = PixelProtocolV1.transcriptHash(peer);
        byte[] counterpartyKey = filled(65, 0x31);
        check("first proposal binds transcript and recipient key",
              proposal.bind(proposalHash, counterpartyKey)
                  && proposal.bind(proposalHash, counterpartyKey));
        check("changed transcript cannot reuse proposal challenge",
              !proposal.bind(filled(32, 0x21), counterpartyKey)
                  && !proposal.allowsConsume(filled(32, 0x21)));
        check("changed recipient key cannot reuse proposal challenge",
              !proposal.bind(proposalHash, filled(65, 0x32))
                  && !proposal.matches(proposalHash, filled(65, 0x32)));
        byte[] senderHash = filled(32, 0x11), recipientHash = filled(32, 0x12);
        PeerImportGate.requireCurrent(peer, peer.expiry - 1, senderHash,
                recipientHash, senderHash, recipientHash, true, true);
        check("expired transfer cannot import", rejected(() ->
              PeerImportGate.requireCurrent(peer, peer.expiry, senderHash,
                  recipientHash, senderHash, recipientHash, true, true)));
        check("revoked sender cannot import", rejected(() ->
              PeerImportGate.requireCurrent(peer, peer.expiry - 1, senderHash,
                  recipientHash, filled(32, 0x13), recipientHash, true, true)));
        check("changed recipient key cannot import", rejected(() ->
              PeerImportGate.requireCurrent(peer, peer.expiry - 1, senderHash,
                  recipientHash, senderHash, filled(32, 0x14), true, true)));
        peer.scope = new byte[32];
        check("revoked overall eligibility cannot import", rejected(() ->
              PeerImportGate.requireCurrent(peer, peer.expiry - 1, senderHash,
                  recipientHash, senderHash, recipientHash, false, true)));
        peer.scope = peer.senderCategory.clone();
        PeerSessionDeadline deadline = PeerSessionDeadline.accepted(1000, 100, 105);
        deadline.requireFresh(5999);
        check("wall-clock rollback cannot extend an accepted transfer",
              rejected(() -> deadline.requireFresh(6000)));
        PeerSessionDeadline capped = PeerSessionDeadline.accepted(1000, 100, 10_000);
        check("long transcript expiry still has a two-minute process limit",
              rejected(() -> capped.requireFresh(121000)));
        byte[] peerWire = PixelProtocolV1.encode(peer);
        Signature peerSigner = Signature.getInstance("SHA256withECDSA");
        KeyPair identityKey = p256.generateKeyPair();
        peerSigner.initSign(identityKey.getPrivate());
        peerSigner.update(peerWire);
        byte[] peerSignature = peerSigner.sign();
        java.security.interfaces.ECPublicKey identityPublic =
                (java.security.interfaces.ECPublicKey) identityKey.getPublic();
        byte[] identityPoint = new byte[65];
        identityPoint[0] = 4;
        System.arraycopy(as32(identityPublic.getW().getAffineX()), 0, identityPoint, 1, 32);
        System.arraycopy(as32(identityPublic.getW().getAffineY()), 0, identityPoint, 33, 32);
        byte[] localIdentityPoint = PixelProtocolV1.scopePublicPoint(
                p256.generateKeyPair().getPrivate());
        byte[] localKeyHash = PixelProtocolV1.peerKeyHash(localIdentityPoint);
        PeerTranscriptGate.Authority authenticated = new PeerTranscriptGate.Authority() {
            public PeerTranscriptGate.Identity authenticateSender(PixelProtocolV1.Transcript t) {
                return new PeerTranscriptGate.Identity(peer.senderMember, peer.senderCategory,
                        identityPoint, PixelProtocolV1.peerKeyHash(identityPoint), false, false);
            }
            public void requireFinalizedPolicy(PixelProtocolV1.Transcript t) { }
            public PeerTranscriptGate.Identity authenticateRecipient(PixelProtocolV1.Transcript t) {
                return new PeerTranscriptGate.Identity(peer.recipientMember,
                        peer.recipientCategory, localIdentityPoint, localKeyHash, false, true);
            }
        };
        java.util.Set<String> consumed = new java.util.HashSet<>();
        PeerTranscriptGate.ReplayStore replay = (challenge, ephemeral, hash) ->
                Arrays.equals(ephemeral, peer.recipientEphemeral)
                && consumed.add(PixelProtocolV1.toHex(challenge));
        check("local ledger refuses an altered recipient ephemeral key",
                !replay.consume(peer.recipientChallenge, peer.senderEphemeral,
                        PixelProtocolV1.transcriptHash(peer)));
        PeerTranscriptGate.Decision decision = PeerTranscriptGate.accept(peerWire,
                peerSignature, peer.recipientMember, peer.recipientCategory,
                peer.recipientChallenge, localKeyHash, 1800000000, authenticated, replay);
        check("attested sender signature and local challenge accept a directed decision",
                decision.action() == 2 && Arrays.equals(decision.transcriptHash(),
                        PixelProtocolV1.transcriptHash(peer)));
        byte[] receiptBytes = decision.acceptanceBytes();
        byte[] originalReceipt = receiptBytes.clone();
        check("recipient receipt binds accepted transcript and exact sender signature",
                receiptBytes.length == 121
                && Arrays.equals(Arrays.copyOfRange(receiptBytes, 25, 57),
                        decision.transcriptHash())
                && Arrays.equals(Arrays.copyOfRange(receiptBytes, 57, 89),
                        peer.recipientMember)
                && Arrays.equals(Arrays.copyOfRange(receiptBytes, 89, 121),
                        java.security.MessageDigest.getInstance("SHA-256").digest(peerSignature)));
        receiptBytes[57] ^= 1;
        byte[] exposedHash = decision.transcriptHash();
        exposedHash[0] ^= 1;
        check("caller mutations cannot change the accepted receipt",
                Arrays.equals(decision.acceptanceBytes(), originalReceipt));
        check("same local challenge cannot be replayed", rejected(() ->
                PeerTranscriptGate.accept(peerWire, peerSignature, peer.recipientMember,
                        peer.recipientCategory, peer.recipientChallenge, localKeyHash, 1800000000,
                        authenticated, replay)));
        check("changed recipient is rejected", rejected(() ->
                PeerTranscriptGate.accept(peerWire, peerSignature, filled(32, 0x34),
                        peer.recipientCategory, peer.recipientChallenge, localKeyHash, 1800000000,
                        authenticated, (challenge, ephemeral, hash) -> true)));
        check("another local signing key cannot claim the recipient receipt", rejected(() ->
                PeerTranscriptGate.accept(peerWire, peerSignature, peer.recipientMember,
                        peer.recipientCategory, peer.recipientChallenge, filled(32, 0x51),
                        1800000000, authenticated, (challenge, ephemeral, hash) -> true)));
        check("expired transcript is rejected", rejected(() ->
                PeerTranscriptGate.accept(peerWire, peerSignature, peer.recipientMember,
                        peer.recipientCategory, peer.recipientChallenge, localKeyHash, 1900000000,
                        authenticated, (challenge, ephemeral, hash) -> true)));
        check("missing authenticated sender is rejected", rejected(() ->
                PeerTranscriptGate.accept(peerWire, peerSignature, peer.recipientMember,
                        peer.recipientCategory, peer.recipientChallenge, localKeyHash, 1800000000,
                        new PeerTranscriptGate.Authority() {
                            public PeerTranscriptGate.Identity authenticateSender(
                                    PixelProtocolV1.Transcript t) { return null; }
                            public PeerTranscriptGate.Identity authenticateRecipient(
                                    PixelProtocolV1.Transcript t) throws Exception {
                                return authenticated.authenticateRecipient(t);
                            }
                            public void requireFinalizedPolicy(PixelProtocolV1.Transcript t) { }
                        }, (challenge, ephemeral, hash) -> true)));
        check("failed finalized policy cannot become a peer decision", rejected(() ->
                PeerTranscriptGate.accept(peerWire, peerSignature, peer.recipientMember,
                        peer.recipientCategory, peer.recipientChallenge, localKeyHash, 1800000000,
                        new PeerTranscriptGate.Authority() {
                            public PeerTranscriptGate.Identity authenticateSender(
                                    PixelProtocolV1.Transcript t) { return null; }
                            public PeerTranscriptGate.Identity authenticateRecipient(
                                    PixelProtocolV1.Transcript t) throws Exception {
                                return authenticated.authenticateRecipient(t);
                            }
                            public void requireFinalizedPolicy(PixelProtocolV1.Transcript t) {
                                throw new SecurityException("unverified policy");
                            }
                        }, (challenge, ephemeral, hash) -> true)));
        check("wrong identity signature is rejected", rejected(() ->
                PeerTranscriptGate.accept(peerWire, new byte[] {0}, peer.recipientMember,
                        peer.recipientCategory, peer.recipientChallenge, localKeyHash, 1800000000,
                        authenticated, (challenge, ephemeral, hash) -> true)));
        byte[] compressedGenerator = PixelProtocolV1.hex(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        check("dstack compressed key expands to the secp256k1 generator",
                PixelProtocolV1.toHex(PixelProtocolV1.expandK1Point(compressedGenerator))
                .equals("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                        + "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"));
        check("wrong stored key hash is rejected before peer signature verification", rejected(() ->
                new PeerTranscriptGate.Identity(peer.senderMember, peer.senderCategory,
                        identityPoint, filled(32, 0x42), false, false)));
        System.out.println("Scope possession proofs");
        byte[] requestContext = filled(32, 0x7a);
        byte[] custodyProof = PixelProtocolV1.signCustodyContext(
                category.getPrivate(), requestContext);
        check("custody key signs the raw DemoV1 request hash once",
                custodyProof.length == 64 && PixelProtocolV1.verifyCustodyContext(
                        custodyProof, category.getPublic(), requestContext));
        check("custody proof rejects another request hash",
                !PixelProtocolV1.verifyCustodyContext(custodyProof,
                        category.getPublic(), filled(32, 0x7b)));
        byte[] possession = PixelProtocolV1.possessionMessage(requestContext);
        byte[] possessionProof = PixelProtocolV1.signPossession(overall.getPrivate(),
                requestContext, PixelProtocolV1.DEPLOYED_APPLICATION, new byte[32]);
        check("application key signs prefixed possession for DemoV1",
                PixelProtocolV1.verifyApplication(possessionProof, overall.getPublic(),
                        possession, PixelProtocolV1.DEPLOYED_APPLICATION, new byte[32], 1));
        check("possession signature is bound to the request context",
                !PixelProtocolV1.verifyApplication(possessionProof, overall.getPublic(),
                        PixelProtocolV1.possessionMessage(filled(32, 0x7b)),
                        PixelProtocolV1.DEPLOYED_APPLICATION, new byte[32], 1));
        System.out.println("AppHash");
        File base = tmp("base.apk", "CODE-A".getBytes("UTF-8"));
        File split = tmp("split_config.arm64_v8a.apk", "NATIVE-A".getBytes("UTF-8"));

        String h1 = AppHash.hex(AppHash.ofCodePaths(Arrays.asList(base, split)));
        String h2 = AppHash.hex(AppHash.ofCodePaths(Arrays.asList(split, base)));
        check("split ordering does not change identity", h1.equals(h2));
        check("app identity encodes as Ethereum bytes32 for proof bridge",
              AppHash.ethereumBytes32(AppHash.ofCodePaths(Arrays.asList(base, split)))
                  .equals("0x" + h1));
        boolean shortHashRejected = false;
        try { AppHash.ethereumBytes32(new byte[31]); }
        catch (IllegalArgumentException e) { shortHashRejected = true; }
        check("non-bytes32 app identity is rejected", shortHashRejected);

        String baseOnly = AppHash.hex(AppHash.ofCodePaths(Collections.singletonList(base)));
        check("a split changes identity (splits are covered, not just base.apk)",
              !h1.equals(baseOnly));

        // Reinstall: same bytes, different randomized /data/app dir.
        File d2 = new File(System.getProperty("java.io.tmpdir"), "edgetee-hosttest/~~rAnd0m==");
        d2.mkdirs();
        File base2 = new File(d2, "base.apk");
        Files.write(base2.toPath(), "CODE-A".getBytes("UTF-8"));
        check("install path does not change identity",
              AppHash.hex(AppHash.ofCodePaths(Collections.singletonList(base2))).equals(baseOnly));

        File tampered = tmp("base.apk", "CODE-B".getBytes("UTF-8"));
        check("one changed byte changes identity",
              !AppHash.hex(AppHash.ofCodePaths(Collections.singletonList(tampered))).equals(baseOnly));

        boolean threw = false;
        try { AppHash.ofCodePaths(Collections.<File>emptyList()); }
        catch (IllegalArgumentException e) { threw = true; }
        check("empty code path list is rejected, not hashed to a constant", threw);

        System.out.println("Canonical encoding");
        byte[] m1 = new Canon().field("d").field(1L).field("2abc").bytes();
        byte[] m2 = new Canon().field("d").field(12L).field("abc").bytes();
        check("epoch/payload boundary is unambiguous", !java.util.Arrays.equals(m1, m2));
        System.out.println("Capture head signature bytes");
        Transcript tr = new Transcript("cap-100", 100L);
        tr.frame(101L, "PIX".getBytes("UTF-8"), "com.x", 0, "none", "deadbeef", "system");
        byte[] h0 = tr.head();
        byte[] mA = tr.headMessage("nonce-A");
        check("head message is domain-separated from the gate's message",
              !java.util.Arrays.equals(mA,
                  new Canon().field("edgetee-supervisor-v1").field("cap-100")
                             .field("nonce-A").field(h0).bytes()));
        check("a different challenge changes the signed bytes",
              !java.util.Arrays.equals(mA, tr.headMessage("nonce-B")));

        Transcript amb1 = new Transcript("cap-1", 1L);
        Transcript amb2 = new Transcript("cap-12", 1L);
        check("session/challenge boundary is unambiguous",
              !java.util.Arrays.equals(amb1.headMessage("2n"), amb2.headMessage("n")));

        tr.gap(102L, "frame_budget_reached", "supervisor");
        check("extending the transcript changes the signed bytes",
              !java.util.Arrays.equals(mA, tr.headMessage("nonce-A")));
        check("signed bytes carry the current head",
              new String(tr.headMessage("nonce-A"), "ISO-8859-1")
                  .endsWith(new String(tr.head(), "ISO-8859-1")));

        System.out.println("Image-link message bytes");
        byte[] np = "NODEPUB".getBytes("UTF-8"), ip = "IMGPUB".getBytes("UTF-8");
        byte[] link1 = new Canon().field("edgetee-img-link-v1").field(np).field(ip).field("aa").bytes();
        byte[] link2 = new Canon().field("edgetee-img-link-v1").field(np).field(ip).field("bb").bytes();
        check("a different running digest changes the link bytes",
              !java.util.Arrays.equals(link1, link2));
        check("link domain is distinct from the head domain",
              !java.util.Arrays.equals(link1,
                  new Canon().field("edgetee-capture-head-v1").field(np).field(ip).field("aa").bytes()));

        System.out.println();
        System.out.println(pass + " passed, " + fail + " failed");
        if (fail > 0) System.exit(1);
    }
}
