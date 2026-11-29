package com.edgetee.supervisor;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Frozen No-OEM v1 byte codec. Admission, freshness and policy are separate gates. */
public final class PixelProtocolV1 {
    public static final long CHAIN_ID = 11155111L;
    public static final long EPOCH = 1L;
    public static final int TRANSCRIPT_SIZE = 520;
    public static final byte[] DEPLOYED_APPLICATION = hex(
            "6aa1136a52ec5f556834e35bf8b558a53a0581a4");
    public static final byte[] DEPLOYED_RUNTIME_HASH = hex(
            "b0deacb6625f229f1a1ec6fc8205fcb670459c2069b18c21c37ea5a20d3ff5c2");
    public static final byte[] DEPLOYED_RUN_ID = hex(
            "b009f60120b41e2acd38109c92ffc4a62b2e7b82eb297649be4bd17a73631240");
    public static final byte[] PIXEL_CATEGORY = hex(
            "ac1caae3735b72f907f96a398ff72e8da701feba4e1a948ee812a2d9d1f94d8d");
    private static final byte[] PEER_DOMAIN = ascii("No-OEM peer transcript v1");
    private static final byte[] TRANSFER_INFO = ascii("No-OEM scope-key transfer v1");
    private static final byte[] DERIVE_INFO = ascii("No-OEM scope seed derive v1/");
    private static final byte[] GRAFFITI_DOMAIN = ascii("No-OEM Graffiti v1");
    private static final byte[] POSSESSION_PREFIX = ascii("No-OEM Graffiti: key possession ");
    private static final BigInteger P256_ORDER = new BigInteger(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    private static final BigInteger K1_PRIME = new BigInteger(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16);
    private static final BigInteger K1_ORDER = new BigInteger(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16);
    private static final ECPoint K1_GENERATOR = new ECPoint(new BigInteger(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 16),
            new BigInteger("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", 16));

    private PixelProtocolV1() { }

    public static final class Transcript {
        public long chainId;
        public byte[] application, runId, senderMember, recipientMember;
        public byte[] senderCategory, recipientCategory, senderChallenge, recipientChallenge;
        public byte[] senderEphemeral, recipientEphemeral, policyBlockHash, scope;
        public long policyBlockNumber, epoch, expiry;
        public int action;
    }

    public static byte[] encode(Transcript t) throws Exception {
        if (t == null || t.chainId != CHAIN_ID || t.epoch != EPOCH
                || t.action < 1 || t.action > 3) throw new IllegalArgumentException("wrong v1 domain");
        fixed(t.application, 20); fixed(t.runId, 32);
        fixed(t.senderMember, 32); fixed(t.recipientMember, 32);
        fixed(t.senderCategory, 32); fixed(t.recipientCategory, 32);
        fixed(t.senderChallenge, 32); fixed(t.recipientChallenge, 32);
        fixed(t.policyBlockHash, 32); fixed(t.scope, 32);
        p256Point(t.senderEphemeral); p256Point(t.recipientEphemeral);
        if (zero(t.runId) || zero(t.policyBlockHash) || zero(t.senderChallenge)
                || zero(t.recipientChallenge) || Arrays.equals(t.senderMember, t.recipientMember))
            throw new IllegalArgumentException("missing or repeated peer identity/challenge");
        if (t.action == 2 && !zero(t.scope)
                && (!Arrays.equals(t.scope, t.senderCategory)
                    || !Arrays.equals(t.scope, t.recipientCategory)))
            throw new IllegalArgumentException("wrong category transfer scope");
        ByteBuffer out = ByteBuffer.allocate(TRANSCRIPT_SIZE);
        out.put(PEER_DOMAIN).put(uint256(t.chainId)).put(t.application).put(t.runId)
           .put(t.senderMember).put(t.recipientMember).put(t.senderCategory)
           .put(t.recipientCategory).put(t.senderChallenge).put(t.recipientChallenge)
           .put(t.senderEphemeral).put(t.recipientEphemeral).put(t.policyBlockHash)
           .putLong(t.policyBlockNumber).put(t.scope).putLong(t.epoch)
           .putLong(t.expiry).put((byte) t.action);
        if (out.position() != TRANSCRIPT_SIZE) throw new IllegalStateException("transcript width");
        return out.array();
    }

    public static Transcript decode(byte[] raw) throws Exception {
        fixed(raw, TRANSCRIPT_SIZE);
        ByteBuffer in = ByteBuffer.wrap(raw);
        if (!Arrays.equals(take(in, PEER_DOMAIN.length), PEER_DOMAIN))
            throw new IllegalArgumentException("wrong peer domain");
        BigInteger chain = new BigInteger(1, take(in, 32));
        if (!chain.equals(BigInteger.valueOf(CHAIN_ID)))
            throw new IllegalArgumentException("wrong chain");
        Transcript t = new Transcript();
        t.chainId = CHAIN_ID;
        t.application = take(in, 20); t.runId = take(in, 32);
        t.senderMember = take(in, 32); t.recipientMember = take(in, 32);
        t.senderCategory = take(in, 32); t.recipientCategory = take(in, 32);
        t.senderChallenge = take(in, 32); t.recipientChallenge = take(in, 32);
        t.senderEphemeral = take(in, 65); t.recipientEphemeral = take(in, 65);
        t.policyBlockHash = take(in, 32); t.policyBlockNumber = in.getLong();
        t.scope = take(in, 32); t.epoch = in.getLong(); t.expiry = in.getLong();
        t.action = Byte.toUnsignedInt(in.get());
        if (!Arrays.equals(encode(t), raw)) throw new IllegalArgumentException("noncanonical peer transcript");
        return t;
    }

    public static byte[] transcriptHash(Transcript t) throws Exception { return sha256(encode(t)); }

    public static byte[] peerKeyHash(byte[] serializedKey) {
        if (serializedKey == null || (serializedKey.length != 33 && serializedKey.length != 65))
            throw new IllegalArgumentException("wrong admitted peer key encoding");
        return Keccak256.digest(serializedKey);
    }

    public static byte[] p256PublicPoint(PublicKey key) throws Exception {
        if (!(key instanceof ECPublicKey)
                || !((ECPublicKey) key).getParams().getOrder().equals(P256_ORDER))
            throw new IllegalArgumentException("P-256 public key required");
        ECPoint point = ((ECPublicKey) key).getW();
        return join(new byte[] {4}, uint256Bytes(point.getAffineX()),
                uint256Bytes(point.getAffineY()));
    }

    /** Signature math only; the caller must authenticate the attested identity key. */
    public static boolean verifyP256Identity(Transcript t, byte[] publicPoint,
                                              byte[] signature, boolean raw) throws Exception {
        return verifyP256Signature(encode(t), publicPoint, signature, raw);
    }

    static boolean verifyP256Signature(byte[] message, byte[] publicPoint,
                                       byte[] signature, boolean raw) throws Exception {
        PublicKey key = p256Point(publicPoint);
        if (signature == null) throw new IllegalArgumentException("missing identity signature");
        byte[] der = signature;
        if (raw) {
            fixed(signature, 64);
            BigInteger r = new BigInteger(1, Arrays.copyOfRange(signature, 0, 32));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
            if (r.signum() == 0 || s.signum() == 0
                    || r.compareTo(P256_ORDER) >= 0 || s.compareTo(P256_ORDER) >= 0) return false;
            der = signatureDer(r, s);
        }
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(key);
        verifier.update(message);
        try { return verifier.verify(der); }
        catch (java.security.SignatureException malformed) { return false; }
    }

    static boolean isLowSP256Raw(byte[] signature) {
        if (signature == null || signature.length != 64) return false;
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(signature, 0, 32));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
        return r.signum() > 0 && r.compareTo(P256_ORDER) < 0
                && s.signum() > 0 && s.compareTo(P256_ORDER.shiftRight(1)) <= 0;
    }

    /** secp256k1 verification math only; admission must authenticate this family and key. */
    public static boolean verifyK1Identity(Transcript t, byte[] publicPoint,
                                            byte[] signature, boolean raw) throws Exception {
        return verifyK1Signature(encode(t), publicPoint, signature, raw);
    }

    static boolean verifyK1Signature(byte[] message, byte[] publicPoint,
                                     byte[] signature, boolean raw) throws Exception {
        fixed(publicPoint, 65);
        if (publicPoint[0] != 4 || signature == null)
            throw new IllegalArgumentException("uncompressed secp256k1 key required");
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(publicPoint, 1, 33));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(publicPoint, 33, 65));
        if (x.compareTo(K1_PRIME) >= 0 || y.compareTo(K1_PRIME) >= 0
                || !y.multiply(y).mod(K1_PRIME)
                    .equals(x.multiply(x).multiply(x).add(BigInteger.valueOf(7)).mod(K1_PRIME)))
            throw new IllegalArgumentException("off-curve secp256k1 point");
        BigInteger[] rs = raw ? rawSignature(signature) : strictDerSignature(signature);
        BigInteger r = rs[0], s = rs[1];
        if (r.signum() <= 0 || s.signum() <= 0
                || r.compareTo(K1_ORDER) >= 0 || s.compareTo(K1_ORDER) >= 0) return false;
        BigInteger z = new BigInteger(1, sha256(message));
        BigInteger inverse = s.modInverse(K1_ORDER);
        ECPoint result = pointAdd(
                pointMultiply(K1_GENERATOR, z.multiply(inverse).mod(K1_ORDER),
                        K1_PRIME, BigInteger.ZERO),
                pointMultiply(new ECPoint(x, y), r.multiply(inverse).mod(K1_ORDER),
                        K1_PRIME, BigInteger.ZERO),
                K1_PRIME, BigInteger.ZERO);
        return !result.equals(ECPoint.POINT_INFINITY)
                && result.getAffineX().mod(K1_ORDER).equals(r);
    }

    /** Convert the dstack category's admitted compressed secp256k1 key for math. */
    public static byte[] expandK1Point(byte[] compressed) {
        fixed(compressed, 33);
        if (compressed[0] != 2 && compressed[0] != 3)
            throw new IllegalArgumentException("compressed secp256k1 point required");
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(compressed, 1, 33));
        if (x.compareTo(K1_PRIME) >= 0) throw new IllegalArgumentException("invalid secp256k1 x");
        BigInteger squared = x.modPow(BigInteger.valueOf(3), K1_PRIME)
                .add(BigInteger.valueOf(7)).mod(K1_PRIME);
        BigInteger y = squared.modPow(K1_PRIME.add(BigInteger.ONE).shiftRight(2), K1_PRIME);
        if (!y.multiply(y).mod(K1_PRIME).equals(squared))
            throw new IllegalArgumentException("off-curve compressed secp256k1 point");
        if (y.testBit(0) != (compressed[0] == 3)) y = K1_PRIME.subtract(y);
        if (y.compareTo(K1_PRIME) >= 0) throw new IllegalArgumentException("invalid secp256k1 y");
        return join(new byte[] {4}, uint256Bytes(x), uint256Bytes(y));
    }

    /** The output is the exact 32-byte digest expected by DemoV1's P-256 verifier. */
    public static byte[] graffitiDigest(byte[] raw, byte[] application, byte[] scope, long epoch)
            throws Exception {
        if (raw == null || epoch != EPOCH) throw new IllegalArgumentException("wrong graffiti input");
        fixed(application, 20); fixed(scope, 32);
        return sha256(join(GRAFFITI_DOMAIN, uint256(CHAIN_ID), application, scope,
                ByteBuffer.allocate(8).putLong(epoch).array(), sha256(raw)));
    }

    /** Preimage to feed SHA256withECDSA; passing graffitiDigest to it double-hashes. */
    public static byte[] graffitiSigningPreimage(byte[] raw, byte[] application,
                                                  byte[] scope, long epoch) throws Exception {
        if (raw == null || epoch != EPOCH) throw new IllegalArgumentException("wrong graffiti input");
        fixed(application, 20); fixed(scope, 32);
        return join(GRAFFITI_DOMAIN, uint256(CHAIN_ID), application, scope,
                ByteBuffer.allocate(8).putLong(epoch).array(), sha256(raw));
    }

    public static byte[] possessionMessage(byte[] contextHash) {
        fixed(contextHash, 32);
        return join(POSSESSION_PREFIX, ascii(toHex(contextHash)));
    }

    public static PrivateKey deriveScopeKey(byte[] seed, byte[] application,
                                             byte[] scope, String purpose) throws Exception {
        scopeSeed(seed); fixed(application, 20); fixed(scope, 32);
        if (!"custody".equals(purpose) && !"application".equals(purpose))
            throw new IllegalArgumentException("wrong scope-key purpose");
        byte[] context = join(uint256(CHAIN_ID), application, scope,
                ByteBuffer.allocate(8).putLong(EPOCH).array());
        byte[] salt = sha256(context);
        for (int counter = 0; counter < 256; counter++) {
            byte[] candidate = hkdf(seed, salt,
                    join(DERIVE_INFO, ascii(purpose), new byte[] {(byte) counter}));
            BigInteger scalar = new BigInteger(1, candidate);
            if (scalar.signum() > 0 && scalar.compareTo(P256_ORDER) < 0)
                return KeyFactory.getInstance("EC")
                        .generatePrivate(new ECPrivateKeySpec(scalar, p256Parameters()));
        }
        throw new IllegalArgumentException("scope scalar derivation exhausted");
    }

    /** SEC1 uncompressed point for a derived P-256 scope key commitment. */
    public static byte[] scopePublicPoint(PrivateKey key) throws Exception {
        if (!(key instanceof ECPrivateKey)) throw new IllegalArgumentException("EC key required");
        ECPrivateKey ec = (ECPrivateKey) key;
        ECParameterSpec params = p256Parameters();
        if (!ec.getParams().getOrder().equals(P256_ORDER)
                || !ec.getParams().getCurve().equals(params.getCurve()))
            throw new IllegalArgumentException("P-256 key required");
        BigInteger scalar = ec.getS();
        if (scalar.signum() <= 0 || scalar.compareTo(P256_ORDER) >= 0)
            throw new IllegalArgumentException("invalid P-256 scalar");
        BigInteger prime = ((java.security.spec.ECFieldFp) params.getCurve().getField()).getP();
        ECPoint sum = pointMultiply(params.getGenerator(), scalar, prime,
                params.getCurve().getA());
        return join(new byte[] {4}, uint256Bytes(sum.getAffineX()), uint256Bytes(sum.getAffineY()));
    }

    /** The 60-byte parcel is nonce12 || encrypted seed32 || GCM tag16. */
    public static byte[] envelopeDigest(byte[] envelope) throws Exception {
        fixed(envelope, 60);
        return MessageDigest.getInstance("SHA-256").digest(envelope);
    }

    public static byte[] sealScopeSeed(Transcript t, PrivateKey senderEphemeral,
                                       byte[] seed, byte[] nonce) throws Exception {
        if (t.action != 2) throw new IllegalArgumentException("not a transfer");
        scopeSeed(seed); fixed(nonce, 12);
        if (!Arrays.equals(scopePublicPoint(senderEphemeral), t.senderEphemeral))
            throw new IllegalArgumentException("sender ephemeral key does not match transcript");
        byte[] digest = transcriptHash(t);
        byte[] key = transferKey(senderEphemeral, t.recipientEphemeral, digest);
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, nonce));
        aes.updateAAD(digest);
        return join(nonce, aes.doFinal(seed));
    }

    public static byte[] openScopeSeed(Transcript t, PrivateKey recipientEphemeral,
                                       byte[] envelope) throws Exception {
        if (t.action != 2) throw new IllegalArgumentException("not a transfer");
        fixed(envelope, 60);
        if (!Arrays.equals(scopePublicPoint(recipientEphemeral), t.recipientEphemeral))
            throw new IllegalArgumentException("recipient ephemeral key does not match transcript");
        byte[] digest = transcriptHash(t);
        byte[] key = transferKey(recipientEphemeral, t.senderEphemeral, digest);
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, Arrays.copyOf(envelope, 12)));
        aes.updateAAD(digest);
        return scopeSeed(aes.doFinal(envelope, 12, 48));
    }

    /** Raw r32||s32, low-S signature accepted by DemoV1's P-256 precompile. */
    static byte[] signApplication(PrivateKey key, byte[] raw, byte[] application,
                                  byte[] scope, long epoch) throws Exception {
        if (!(key instanceof ECPrivateKey) || !((ECPrivateKey) key).getParams()
                .getOrder().equals(P256_ORDER) || !hasGraffitiPrefix(raw))
            throw new SecurityException("P-256 application key and approved graffiti required");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        signer.update(graffitiSigningPreimage(raw, application, scope, epoch));
        return rawLowS(signer.sign());
    }

    /** DemoV1's custody proof signs its Keccak context hash as a prehash. */
    public static byte[] signCustodyContext(PrivateKey custodyKey, byte[] contextHash)
            throws Exception {
        fixed(contextHash, 32);
        if (!(custodyKey instanceof ECPrivateKey)
                || !((ECPrivateKey) custodyKey).getParams().getOrder().equals(P256_ORDER))
            throw new SecurityException("P-256 custody key required");
        Signature signer = Signature.getInstance("NONEwithECDSA");
        signer.initSign(custodyKey);
        signer.update(contextHash);
        return rawLowS(signer.sign());
    }

    /** Possession uses the application key and approved prefixed raw bytes. */
    public static byte[] signPossession(PrivateKey applicationKey, byte[] contextHash,
                                        byte[] application, byte[] scope) throws Exception {
        return signApplication(applicationKey, possessionMessage(contextHash),
                application, scope, EPOCH);
    }

    public static boolean verifyCustodyContext(byte[] signatureRaw, PublicKey custodyKey,
                                               byte[] contextHash) throws Exception {
        fixed(signatureRaw, 64); fixed(contextHash, 32);
        if (!(custodyKey instanceof ECPublicKey)
                || !((ECPublicKey) custodyKey).getParams().getOrder().equals(P256_ORDER))
            throw new IllegalArgumentException("P-256 custody key required");
        BigInteger[] rs = rawSignature(signatureRaw);
        if (rs[0].signum() == 0 || rs[1].signum() == 0
                || rs[0].compareTo(P256_ORDER) >= 0 || rs[1].compareTo(P256_ORDER) >= 0)
            return false;
        Signature verifier = Signature.getInstance("NONEwithECDSA");
        verifier.initVerify(custodyKey);
        verifier.update(contextHash);
        return verifier.verify(signatureDer(rs[0], rs[1]));
    }

    static byte[] rawLowS(byte[] der) {
        if (der.length < 8 || der[0] != 0x30 || (der[1] & 255) != der.length - 2
                || der[2] != 0x02) throw new SecurityException("invalid ECDSA DER");
        int rLength = der[3] & 255;
        int sTag = 4 + rLength;
        if (rLength == 0 || sTag + 2 > der.length || der[sTag] != 0x02)
            throw new SecurityException("invalid ECDSA r");
        int sLength = der[sTag + 1] & 255;
        if (sLength == 0 || sTag + 2 + sLength != der.length)
            throw new SecurityException("invalid ECDSA s");
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(der, 4, sTag));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(der, sTag + 2, der.length));
        if (r.signum() == 0 || r.compareTo(P256_ORDER) >= 0
                || s.signum() == 0 || s.compareTo(P256_ORDER) >= 0)
            throw new SecurityException("out-of-range ECDSA signature");
        if (s.compareTo(P256_ORDER.shiftRight(1)) > 0) s = P256_ORDER.subtract(s);
        return join(uint256Bytes(r), uint256Bytes(s));
    }

    public static boolean verifyApplication(byte[] signatureRaw, PublicKey key, byte[] raw,
                                            byte[] application, byte[] scope, long epoch)
            throws Exception {
        fixed(signatureRaw, 64);
        if (!(key instanceof ECPublicKey) || !((ECPublicKey) key).getParams()
                .getOrder().equals(P256_ORDER)) throw new IllegalArgumentException("P-256 key required");
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(signatureRaw, 0, 32));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(signatureRaw, 32, 64));
        if (r.signum() == 0 || s.signum() == 0
                || r.compareTo(P256_ORDER) >= 0 || s.compareTo(P256_ORDER) >= 0) return false;
        byte[] der = signatureDer(r, s);
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(key);
        verifier.update(graffitiSigningPreimage(raw, application, scope, epoch));
        return verifier.verify(der);
    }

    private static boolean hasGraffitiPrefix(byte[] raw) {
        byte[] prefix = ascii("No-OEM Graffiti: ");
        if (raw == null || raw.length < prefix.length) return false;
        for (int i = 0; i < prefix.length; i++) if (raw[i] != prefix[i]) return false;
        return true;
    }

    private static byte[] signatureDer(BigInteger r, BigInteger s) {
        byte[] rb = r.toByteArray(), sb = s.toByteArray();
        return join(new byte[] {0x30, (byte) (4 + rb.length + sb.length),
                0x02, (byte) rb.length}, rb, new byte[] {0x02, (byte) sb.length}, sb);
    }

    private static BigInteger[] rawSignature(byte[] raw) {
        fixed(raw, 64);
        return new BigInteger[] {
            new BigInteger(1, Arrays.copyOfRange(raw, 0, 32)),
            new BigInteger(1, Arrays.copyOfRange(raw, 32, 64))
        };
    }

    private static BigInteger[] strictDerSignature(byte[] der) {
        if (der.length < 8 || der.length > 72 || der[0] != 0x30
                || (der[1] & 255) != der.length - 2 || der[2] != 0x02)
            throw new IllegalArgumentException("invalid ECDSA DER");
        int rLength = der[3] & 255;
        int sTag = 4 + rLength;
        if (rLength < 1 || rLength > 33 || sTag + 2 > der.length || der[sTag] != 0x02)
            throw new IllegalArgumentException("invalid DER r");
        int sLength = der[sTag + 1] & 255;
        if (sLength < 1 || sLength > 33 || sTag + 2 + sLength != der.length)
            throw new IllegalArgumentException("invalid DER s");
        if ((der[4] & 0x80) != 0 || (der[sTag + 2] & 0x80) != 0
                || (rLength > 1 && der[4] == 0 && (der[5] & 0x80) == 0)
                || (sLength > 1 && der[sTag + 2] == 0 && (der[sTag + 3] & 0x80) == 0))
            throw new IllegalArgumentException("noncanonical DER integer");
        return new BigInteger[] {
            new BigInteger(1, Arrays.copyOfRange(der, 4, sTag)),
            new BigInteger(1, Arrays.copyOfRange(der, sTag + 2, der.length))
        };
    }

    private static byte[] transferKey(PrivateKey own, byte[] peerPoint, byte[] digest)
            throws Exception {
        if (!(own instanceof ECPrivateKey)
                || !((ECPrivateKey) own).getParams().getOrder().equals(P256_ORDER)
                || !((ECPrivateKey) own).getParams().getCurve().equals(p256Parameters().getCurve()))
            throw new IllegalArgumentException("P-256 ephemeral private key required");
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(own);
        agreement.doPhase(p256Point(peerPoint), true);
        return hkdf(agreement.generateSecret(), digest, TRANSFER_INFO);
    }

    private static PublicKey p256Point(byte[] raw) throws Exception {
        fixed(raw, 65);
        if (raw[0] != 4) throw new IllegalArgumentException("compressed or invalid P-256 point");
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(raw, 1, 33));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(raw, 33, 65));
        ECParameterSpec params = p256Parameters();
        BigInteger p = ((java.security.spec.ECFieldFp) params.getCurve().getField()).getP();
        if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0
                || !y.multiply(y).mod(p).equals(x.multiply(x).multiply(x)
                    .add(params.getCurve().getA().multiply(x))
                    .add(params.getCurve().getB()).mod(p)))
            throw new IllegalArgumentException("off-curve P-256 point");
        return KeyFactory.getInstance("EC")
                .generatePublic(new ECPublicKeySpec(new ECPoint(x, y), params));
    }

    private static ECParameterSpec p256Parameters() throws Exception {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        return parameters.getParameterSpec(ECParameterSpec.class);
    }

    private static byte[] hkdf(byte[] input, byte[] salt, byte[] info) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = mac.doFinal(input);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info); mac.update((byte) 1);
        return mac.doFinal();
    }

    private static byte[] scopeSeed(byte[] seed) {
        fixed(seed, 32);
        if (zero(seed)) throw new IllegalArgumentException("zero scope seed");
        return seed;
    }

    private static byte[] sha256(byte[] value) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(value);
    }

    private static byte[] uint256(long value) {
        if (value < 0) throw new IllegalArgumentException("negative uint256");
        return ByteBuffer.allocate(32).putLong(24, value).array();
    }

    private static byte[] uint256Bytes(BigInteger value) {
        if (value.signum() < 0 || value.bitLength() > 256)
            throw new IllegalArgumentException("out-of-range coordinate");
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        System.arraycopy(raw, Math.max(0, raw.length - 32), out,
                Math.max(0, 32 - raw.length), Math.min(32, raw.length));
        return out;
    }

    private static ECPoint pointAdd(ECPoint a, ECPoint b, BigInteger p, BigInteger curveA) {
        if (a.equals(ECPoint.POINT_INFINITY)) return b;
        if (b.equals(ECPoint.POINT_INFINITY)) return a;
        BigInteger x1 = a.getAffineX(), y1 = a.getAffineY();
        BigInteger x2 = b.getAffineX(), y2 = b.getAffineY();
        if (x1.equals(x2) && y1.add(y2).mod(p).signum() == 0)
            return ECPoint.POINT_INFINITY;
        BigInteger slope = a.equals(b)
                ? x1.multiply(x1).multiply(BigInteger.valueOf(3)).add(curveA)
                    .multiply(y1.shiftLeft(1).modInverse(p)).mod(p)
                : y2.subtract(y1).multiply(x2.subtract(x1).mod(p).modInverse(p)).mod(p);
        BigInteger x3 = slope.multiply(slope).subtract(x1).subtract(x2).mod(p);
        BigInteger y3 = slope.multiply(x1.subtract(x3)).subtract(y1).mod(p);
        return new ECPoint(x3, y3);
    }

    private static ECPoint pointMultiply(ECPoint base, BigInteger scalar,
                                         BigInteger p, BigInteger curveA) {
        ECPoint sum = ECPoint.POINT_INFINITY, addend = base;
        for (int i = 0; i < scalar.bitLength(); i++) {
            if (scalar.testBit(i)) sum = pointAdd(sum, addend, p, curveA);
            addend = pointAdd(addend, addend, p, curveA);
        }
        return sum;
    }

    private static byte[] take(ByteBuffer in, int size) {
        byte[] out = new byte[size]; in.get(out); return out;
    }

    private static byte[] join(byte[]... parts) {
        int size = 0; for (byte[] part : parts) size += part.length;
        byte[] out = new byte[size]; int at = 0;
        for (byte[] part : parts) { System.arraycopy(part, 0, out, at, part.length); at += part.length; }
        return out;
    }

    private static byte[] ascii(String value) { return value.getBytes(StandardCharsets.US_ASCII); }

    public static byte[] hex(String value) {
        if ((value.length() & 1) != 0) throw new IllegalArgumentException("odd hex length");
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = asciiHexDigit(value.charAt(2 * i));
            int lo = asciiHexDigit(value.charAt(2 * i + 1));
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("invalid hex");
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static int asciiHexDigit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    public static String toHex(byte[] value) {
        StringBuilder out = new StringBuilder(value.length * 2);
        for (byte b : value) out.append(Character.forDigit((b >>> 4) & 15, 16))
                                .append(Character.forDigit(b & 15, 16));
        return out.toString();
    }

    private static void fixed(byte[] value, int size) {
        if (value == null || value.length != size)
            throw new IllegalArgumentException("expected " + size + " bytes");
    }

    private static boolean zero(byte[] value) {
        for (byte b : value) if (b != 0) return false;
        return true;
    }
}
