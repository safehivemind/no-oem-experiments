package com.edgetee.supervisor;

import java.security.PrivateKey;

/** Pixel-side signing boundary for the two application scopes. */
public final class ApplicationGraffitiSigner {
    private ApplicationGraffitiSigner() { }

    public static final class Signatures {
        public final byte[] rawMessage;
        public final byte[] categoryRaw;
        public final byte[] overallRaw;
        public final long policyEpoch;

        private Signatures(byte[] rawMessage, byte[] categoryRaw, byte[] overallRaw,
                           long policyEpoch) {
            this.rawMessage = rawMessage;
            this.categoryRaw = categoryRaw;
            this.overallRaw = overallRaw;
            this.policyEpoch = policyEpoch;
        }
    }

    /** Keys arrive through a separate authenticated transfer; this method
     * cannot sign caller-supplied raw bytes or a caller-supplied digest. */
    public static Signatures signBoth(PeerPolicyGate.Permit permit, PrivateKey category,
                                      PrivateKey overall, byte[] categoryScope,
                                      byte[] utf8Suffix) throws Exception {
        if (permit == null || category == null || overall == null)
            throw new SecurityException("admission and both scope keys required");
        if (categoryScope == null || categoryScope.length != 32
                || java.util.Arrays.equals(categoryScope, new byte[32])
                || permit.epoch != PixelProtocolV1.EPOCH)
            throw new SecurityException("v1 category scope and epoch required");
        byte[] message = GraffitiMessage.fromUtf8Suffix(utf8Suffix);
        return new Signatures(message,
                PixelProtocolV1.signApplication(category, message,
                        PixelProtocolV1.DEPLOYED_APPLICATION, categoryScope, permit.epoch),
                PixelProtocolV1.signApplication(overall, message,
                        PixelProtocolV1.DEPLOYED_APPLICATION, new byte[32], permit.epoch),
                permit.epoch);
    }
}
