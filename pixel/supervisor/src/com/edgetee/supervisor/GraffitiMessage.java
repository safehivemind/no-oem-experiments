package com.edgetee.supervisor;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/** The byte-exact public canary invariant for future application-key signers. */
public final class GraffitiMessage {
    private static final byte[] PREFIX = "No-OEM Graffiti: ".getBytes(StandardCharsets.US_ASCII);

    private GraffitiMessage() { }

    /**
     * The only message constructor an application-key signer may use. The input is
     * a UTF-8 suffix, never a complete caller-supplied message or digest.
     */
    public static byte[] fromUtf8Suffix(byte[] suffix) throws CharacterCodingException {
        if (suffix == null) throw new IllegalArgumentException("null suffix");
        StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(suffix));
        byte[] out = new byte[PREFIX.length + suffix.length];
        System.arraycopy(PREFIX, 0, out, 0, PREFIX.length);
        System.arraycopy(suffix, 0, out, PREFIX.length, suffix.length);
        return out;
    }

    /** Byte predicate used by the public canary contract, with no UTF-8 parsing. */
    public static boolean hasExactPrefix(byte[] rawMessage) {
        if (rawMessage == null || rawMessage.length < PREFIX.length) return false;
        for (int i = 0; i < PREFIX.length; i++)
            if (rawMessage[i] != PREFIX[i]) return false;
        return true;
    }
}
