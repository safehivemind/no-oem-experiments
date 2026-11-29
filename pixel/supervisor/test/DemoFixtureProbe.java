import com.edgetee.supervisor.DemoV1RequestCodec;
import com.edgetee.supervisor.PixelProtocolV1;
import java.math.BigInteger;

/** Prints the exact request context hash from the independent application fixture. */
public final class DemoFixtureProbe {
    private static byte[] bytes(String value) {
        return PixelProtocolV1.hex(value.startsWith("0x") ? value.substring(2) : value);
    }

    public static void main(String[] args) {
        if (args.length != 15) throw new IllegalArgumentException("application and 14 request fields required");
        DemoV1RequestCodec.Request r = new DemoV1RequestCodec.Request();
        r.action = Integer.parseInt(args[1]);
        r.category = bytes(args[2]); r.owner = bytes(args[3]);
        r.memberSigner = bytes(args[4]); r.sessionKeyHash = bytes(args[5]);
        r.nonce = new BigInteger(args[6]); r.validUntil = Long.parseLong(args[7]);
        r.scope = bytes(args[8]); r.epoch = Long.parseLong(args[9]);
        r.keyX = new BigInteger(args[10]); r.keyY = new BigInteger(args[11]);
        r.envelopeDigest = bytes(args[12]);
        r.appKeyX = new BigInteger(args[13]); r.appKeyY = new BigInteger(args[14]);
        System.out.println(PixelProtocolV1.toHex(DemoV1RequestCodec.contextHash(bytes(args[0]), r)));
    }
}
