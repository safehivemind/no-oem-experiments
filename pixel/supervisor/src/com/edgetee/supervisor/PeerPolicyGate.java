package com.edgetee.supervisor;

/** A signing decision must carry both finalized contract policy and peer policy. */
public final class PeerPolicyGate {
    private PeerPolicyGate() { }

    /** In-process capability passed only after the measured gate checks proof flags. */
    public static final class Permit {
        public final long epoch;
        public final long moduleEpoch;
        private Permit(long epoch, long moduleEpoch) {
            this.epoch = epoch;
            this.moduleEpoch = moduleEpoch;
        }
    }

    public static Permit require(boolean accountProof, boolean peerProof, boolean policyVerified,
                        boolean allowedCaller, String moduleId, long moduleEpoch,
                        long applicationEpoch,
                        long chainId, long finalizedAgeSeconds) {
        if (!accountProof || !peerProof || !policyVerified)
            throw new SecurityException("finalized application and peer proofs are required");
        if (chainId != 11155111L || finalizedAgeSeconds < 0 || finalizedAgeSeconds > 1800)
            throw new SecurityException("wrong or stale Sepolia policy block");
        if (!allowedCaller || moduleId == null
                || !moduleId.matches("0x[0-9a-fA-F]{64}")
                || moduleId.matches("0x0{64}") || moduleEpoch <= 0
                || applicationEpoch != PixelProtocolV1.EPOCH)
            throw new SecurityException("caller or policy module is not authorized");
        return new Permit(applicationEpoch, moduleEpoch);
    }
}
