package com.edgetee.supervisor;

import java.util.Arrays;

/** Host check of RAM-key enrollment gate; invoke twice to compare process hashes. */
public final class ProcessPeerKeyTest {
    public static void main(String[] args) throws Exception {
        byte[] point = ProcessPeerKey.publicPoint();
        byte[] hash = ProcessPeerKey.sessionKeyHash();
        byte[] member = new byte[32]; member[31] = 1;
        try {
            ProcessPeerKey.admittedPublicPoint(member);
            throw new AssertionError("unadmitted process key was usable");
        } catch (SecurityException expected) { }
        byte[] wrong = hash.clone(); wrong[0] ^= 1;
        try {
            ProcessPeerKey.markAdmitted(member, wrong);
            throw new AssertionError("wrong finalized session hash was accepted");
        } catch (SecurityException expected) { }
        ProcessPeerKey.markAdmitted(member, hash);
        if (!Arrays.equals(point, ProcessPeerKey.admittedPublicPoint(member))
                || ProcessPeerKey.signAdmissionLink(new byte[] {1}).length == 0)
            throw new AssertionError("admitted process key changed or failed to sign");
        System.out.println(PixelProtocolV1.toHex(hash));
    }
}
