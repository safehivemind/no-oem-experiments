package computer.teleport.tracedemo;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;

final class ReceiptEncoding {
    static byte[] digest(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    static String hex(byte[] bytes) {
        char[] alphabet = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            out[i * 2] = alphabet[(bytes[i] & 255) >>> 4];
            out[i * 2 + 1] = alphabet[bytes[i] & 15];
        }
        return new String(out);
    }

    static String b64(byte[] bytes) { return Base64.getEncoder().encodeToString(bytes); }
    static String requestHash(byte[] receipt) throws Exception {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest(receipt));
    }
    static byte[] utf8(String data) { return data.getBytes(StandardCharsets.UTF_8); }
    static byte[] sign(byte[] receipt, PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(key);
        signature.update(receipt);
        return signature.sign();
    }
    private ReceiptEncoding() {}
}
