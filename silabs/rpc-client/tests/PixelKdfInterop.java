import com.edgetee.supervisor.ScopeKeyEnvelope;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

/** Cross-check the provisional Pixel KDF against the SiLabs test vector. */
public final class PixelKdfInterop {
    private static byte[] hex(String s) {
        return java.util.HexFormat.of().parseHex(s);
    }

    public static void main(String[] args) throws Exception {
        byte[] digest = hex("d63578710a2fe49c3c3c93d35c16704f86db173fdd1dfec4ecaa754d9df2012d");
        byte[] raw = hex("04cfc746589e4a140785b3bf94c7269ad1b17ad259fbe717c276ae0b0e749833a"
                + "f9ee25d020b5be979be4f9367e271322ce8a1006aef0e41f611e7bb1930978ef8");
        byte[] expected = hex("029cc4952be33a31282a247cf6d4d62f1aaa01e4cc1d48c7dc9fcf4f2ee9556f");
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec curve = parameters.getParameterSpec(ECParameterSpec.class);
        KeyFactory factory = KeyFactory.getInstance("EC");
        PrivateKey ephemeral = factory.generatePrivate(new ECPrivateKeySpec(BigInteger.valueOf(202), curve));
        ECPoint point = new ECPoint(new BigInteger(1, Arrays.copyOfRange(raw, 1, 33)),
                                    new BigInteger(1, Arrays.copyOfRange(raw, 33, 65)));
        PublicKey recipient = factory.generatePublic(new ECPublicKeySpec(point, curve));
        Method derive = ScopeKeyEnvelope.class.getDeclaredMethod(
                "derive", PrivateKey.class, PublicKey.class, byte[].class);
        derive.setAccessible(true);
        byte[] actual = (byte[]) derive.invoke(null, ephemeral, recipient, digest);
        if (!Arrays.equals(actual, expected)) throw new AssertionError("Pixel KDF disagrees with vector");
        System.out.println("Pixel provisional KDF matches SiLabs vector");
    }
}
