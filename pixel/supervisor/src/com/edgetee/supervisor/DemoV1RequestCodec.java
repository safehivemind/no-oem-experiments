package com.edgetee.supervisor;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/** Exact DemoV1.contextHash(Request) ABI encoder for the deployed application. */
public final class DemoV1RequestCodec {
    private static final byte[] DOMAIN = "NO_OEM_APPLICATION_V1"
            .getBytes(StandardCharsets.US_ASCII);

    private DemoV1RequestCodec() { }

    public static final class Request {
        public int action;
        public byte[] category, owner, memberSigner, sessionKeyHash, scope, envelopeDigest;
        public BigInteger nonce, keyX, keyY, appKeyX, appKeyY;
        public long validUntil, epoch;
    }

    public static byte[] contextHash(byte[] application, Request request) {
        return contextHashFromEncoded(application, encodeRequest(request));
    }

    static byte[] contextHashFromEncoded(byte[] application, byte[] requestAbi) {
        fixed(application, 20);
        fixed(requestAbi, 14 * 32);
        ByteBuffer abi = ByteBuffer.allocate(19 * 32);
        abi.put(word(BigInteger.valueOf(17L * 32))); // dynamic domain tail offset
        abi.put(word(BigInteger.valueOf(PixelProtocolV1.CHAIN_ID)));
        abi.put(address(application));
        abi.put(requestAbi);
        abi.put(word(BigInteger.valueOf(DOMAIN.length)));
        abi.put(DOMAIN);
        return Keccak256.digest(abi.array());
    }

    /** Canonical 14-word ABI encoding copied verbatim into Pixel proof v2. */
    public static byte[] encodeRequest(Request request) {
        if (request == null || request.action < 0 || request.action > 3
                || request.epoch != PixelProtocolV1.EPOCH)
            throw new IllegalArgumentException("invalid DemoV1 request");
        ByteBuffer abi = ByteBuffer.allocate(14 * 32);
        abi.put(word(BigInteger.valueOf(request.action)));
        abi.put(bytes32(request.category));
        abi.put(address(request.owner));
        abi.put(address(request.memberSigner));
        abi.put(bytes32(request.sessionKeyHash));
        abi.put(word(request.nonce));
        abi.put(word(unsignedLong(request.validUntil)));
        abi.put(bytes32(request.scope));
        abi.put(word(BigInteger.valueOf(request.epoch)));
        abi.put(word(request.keyX));
        abi.put(word(request.keyY));
        abi.put(bytes32(request.envelopeDigest));
        abi.put(word(request.appKeyX));
        abi.put(word(request.appKeyY));
        return abi.array();
    }

    private static byte[] address(byte[] value) {
        fixed(value, 20);
        byte[] word = new byte[32];
        System.arraycopy(value, 0, word, 12, 20);
        return word;
    }

    private static byte[] bytes32(byte[] value) { fixed(value, 32); return value; }

    private static byte[] word(BigInteger value) {
        if (value == null || value.signum() < 0 || value.bitLength() > 256)
            throw new IllegalArgumentException("uint256 out of range");
        byte[] raw = value.toByteArray(), out = new byte[32];
        System.arraycopy(raw, Math.max(0, raw.length - 32), out,
                Math.max(0, 32 - raw.length), Math.min(32, raw.length));
        return out;
    }

    private static BigInteger unsignedLong(long value) {
        BigInteger number = BigInteger.valueOf(value);
        return value < 0 ? number.add(BigInteger.ONE.shiftLeft(64)) : number;
    }

    private static void fixed(byte[] value, int width) {
        if (value == null || value.length != width)
            throw new IllegalArgumentException("expected " + width + " bytes");
    }
}
