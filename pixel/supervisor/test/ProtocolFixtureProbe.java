import com.edgetee.supervisor.PixelProtocolV1;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;

/** JVM probe consumed by the shared JSON fixture comparison. */
public final class ProtocolFixtureProbe {
    private interface Attempt { void run() throws Exception; }
    private static boolean rejected(Attempt attempt) {
        try { attempt.run(); return false; }
        catch (Exception expected) { return true; }
    }

    private static PrivateKey key(String scalar) throws Exception {
        AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
        p.init(new ECGenParameterSpec("secp256r1"));
        return KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(
                new BigInteger(scalar), p.getParameterSpec(ECParameterSpec.class)));
    }

    private static void emit(String name, byte[] value) {
        System.out.println(name + "=" + PixelProtocolV1.toHex(value));
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 15) throw new IllegalArgumentException("fifteen fixture inputs required");
        PixelProtocolV1.Transcript t = PixelProtocolV1.decode(PixelProtocolV1.hex(args[0]));
        byte[] seed = PixelProtocolV1.hex(args[1]);
        byte[] nonce = PixelProtocolV1.hex(args[2]);
        emit("encoded", PixelProtocolV1.encode(t));
        emit("transcript_hash", PixelProtocolV1.transcriptHash(t));
        emit("envelope", PixelProtocolV1.sealScopeSeed(t, key(args[3]), seed, nonce));
        emit("opened_seed", PixelProtocolV1.openScopeSeed(t, key(args[4]),
                PixelProtocolV1.sealScopeSeed(t, key(args[3]), seed, nonce)));
        emit("custody_public", PixelProtocolV1.scopePublicPoint(
                PixelProtocolV1.deriveScopeKey(seed, t.application, t.scope, "custody")));
        emit("application_public", PixelProtocolV1.scopePublicPoint(
                PixelProtocolV1.deriveScopeKey(seed, t.application, t.scope, "application")));
        byte[] graffiti = PixelProtocolV1.hex(args[5]);
        emit("graffiti_digest", PixelProtocolV1.graffitiDigest(
                graffiti, t.application, t.scope, t.epoch));
        emit("possession_raw", PixelProtocolV1.possessionMessage(PixelProtocolV1.hex(args[6])));
        emit("possession_digest", PixelProtocolV1.graffitiDigest(
                PixelProtocolV1.possessionMessage(PixelProtocolV1.hex(args[6])),
                t.application, t.scope, t.epoch));
        emit("application_fixture_digest", PixelProtocolV1.graffitiDigest(
                PixelProtocolV1.possessionMessage(PixelProtocolV1.hex(args[7])),
                PixelProtocolV1.hex("1111111111111111111111111111111111111111"),
                PixelProtocolV1.hex(args[8]), 1));
        emit("deployed_application_digest", PixelProtocolV1.graffitiDigest(
                PixelProtocolV1.possessionMessage(PixelProtocolV1.hex(args[7])),
                PixelProtocolV1.DEPLOYED_APPLICATION, PixelProtocolV1.hex(args[8]), 1));
        emit("forbidden_raw_digest", PixelProtocolV1.graffitiDigest(
                PixelProtocolV1.hex(args[12]),
                PixelProtocolV1.hex("1111111111111111111111111111111111111111"),
                PixelProtocolV1.hex(args[8]), 1));
        emit("deployed_application", PixelProtocolV1.DEPLOYED_APPLICATION);
        emit("deployed_runtime_hash", PixelProtocolV1.DEPLOYED_RUNTIME_HASH);
        System.out.println("identity_p256_der_verified=" + PixelProtocolV1.verifyP256Identity(
                t, PixelProtocolV1.hex(args[9]), PixelProtocolV1.hex(args[10]), false));
        System.out.println("identity_p256_raw_verified=" + PixelProtocolV1.verifyP256Identity(
                t, PixelProtocolV1.hex(args[9]), PixelProtocolV1.hex(args[11]), true));
        System.out.println("identity_k1_der_verified=" + PixelProtocolV1.verifyK1Identity(
                t, PixelProtocolV1.hex(args[13]), PixelProtocolV1.hex(args[14]), false));
        byte[] changedK1Signature = PixelProtocolV1.hex(args[14]);
        changedK1Signature[changedK1Signature.length - 1] ^= 1;
        System.out.println("identity_k1_bad_signature_rejected=" +
                !PixelProtocolV1.verifyK1Identity(t, PixelProtocolV1.hex(args[13]),
                        changedK1Signature, false));
        byte[] offCurveK1 = PixelProtocolV1.hex(args[13]);
        offCurveK1[1] ^= 1;
        System.out.println("identity_k1_off_curve_rejected=" + rejected(() ->
                PixelProtocolV1.verifyK1Identity(t, offCurveK1,
                        PixelProtocolV1.hex(args[14]), false)));
        byte[] parcel = PixelProtocolV1.sealScopeSeed(t, key(args[3]), seed, nonce);
        byte[] tamperedParcel = parcel.clone();
        tamperedParcel[tamperedParcel.length - 1] ^= 1;
        System.out.println("tampered_parcel_rejected=" + rejected(() ->
                PixelProtocolV1.openScopeSeed(t, key(args[4]), tamperedParcel)));
        t.recipientChallenge[0] ^= 1;
        System.out.println("identity_changed_recipient_rejected=" + !PixelProtocolV1.verifyP256Identity(
                t, PixelProtocolV1.hex(args[9]), PixelProtocolV1.hex(args[10]), false));
        System.out.println("identity_k1_changed_recipient_rejected=" + !PixelProtocolV1.verifyK1Identity(
                t, PixelProtocolV1.hex(args[13]), PixelProtocolV1.hex(args[14]), false));
        System.out.println("changed_challenge_rejected=" + rejected(() ->
                PixelProtocolV1.openScopeSeed(t, key(args[4]), parcel)));
        t.recipientChallenge[0] ^= 1;
        System.out.println("wrong_recipient_key_rejected=" + rejected(() ->
                PixelProtocolV1.openScopeSeed(t, key("8"), parcel)));
        t.epoch = 2;
        System.out.println("wrong_epoch_rejected=" + rejected(() -> PixelProtocolV1.encode(t)));
        System.out.println("zero_seed_rejected=" + rejected(() ->
                PixelProtocolV1.deriveScopeKey(new byte[32], t.application, t.scope, "custody")));
    }
}
