package com.edgetee.loader;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

/**
 * Measured WASM loader — the FIXED part of the TCB.
 *
 * The loader APK itself is measured by verifiedBootHash (baked into the system
 * partition). It runs a DYNAMIC workload W (a .wasm) without reflashing, and
 * binds W's identity into a hardware-rooted attestation:
 *
 *   challenge = sha256(W) || nonce      // Titan M2 signs over this at keygen
 *
 * A verifier then learns, hardware-rooted:
 *   genuine Titan M2 + deviceLocked + verifiedBootHash == this loader
 *   + the attested key was minted while running workload sha256(W).
 *
 * Invoke:
 *   adb push sum.js /sdcard/Android/data/com.edgetee.loader/files/workload.js
 *   adb shell am start -n com.edgetee.loader/.LoaderActivity \
 *       -e input '{"nums":[1,2,3,4]}' -e nonce 00 -e strongbox true
 *   adb pull /sdcard/Android/data/com.edgetee.loader/files/workload.pem
 *   adb pull /sdcard/Android/data/com.edgetee.loader/files/workload.json
 */
public class LoaderActivity extends Activity {
    private static final String TAG = "EdgeTeeLoader";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        File dir = getExternalFilesDir(null);
        try {
            run(dir);
        } catch (Exception e) {
            Log.e(TAG, "loader failed", e);
            try (FileOutputStream f = new FileOutputStream(new File(dir, "workload.err"))) {
                f.write((e.toString() + "\n").getBytes());
            } catch (Exception ignored) {}
        }
        finish();
    }

    private void run(File dir) throws Exception {
        boolean strongBox = !"false".equalsIgnoreCase(getIntent().getStringExtra("strongbox"));
        byte[] input = orDefault(getIntent().getStringExtra("input"), "{}").getBytes("UTF-8");
        byte[] nonce = hexToBytes(orDefault(getIntent().getStringExtra("nonce"), "00"));

        // Fixed engine (measured TCB), shipped read-only inside the APK.
        byte[] engine = readAll(getAssets().open("engine.wasm"));
        // The dynamic workload: raw JS pushed to app storage — never reflashed in.
        byte[] workload = Files.readAllBytes(new File(dir, "workload.js").toPath());
        byte[] h = MessageDigest.getInstance("SHA-256").digest(workload);   // workload id = sha256(JS)

        // 1. Hardware-root the workload id: attested key, challenge = h||nonce.
        // The key PERSISTS across runs (pass -e fresh true to re-mint) so a
        // multi-phase workload (announce -> encrypted bids -> resolve) keeps
        // one identity: encrypt-to-key at announce, decrypt at resolve.
        String alias = "wk_" + bytesToHex(h);
        byte[] challenge = concat(h, nonce);
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(alias)
                && "true".equalsIgnoreCase(getIntent().getStringExtra("fresh")))
            ks.deleteEntry(alias);
        if (!ks.containsAlias(alias)) {
            KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(
                    alias, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_AGREE_KEY)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge);
            if (strongBox) b.setIsStrongBoxBacked(true);
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            kpg.initialize(b.build());
            kpg.generateKeyPair();
        }
        Certificate[] chain = ks.getCertificateChain(alias);

        // 2. Per-workload sealing key, derived in the TEE from a non-extractable root.
        javax.crypto.SecretKey wkSeal = Keys.deriveWorkloadKey(h, strongBox);

        // 3. Run W in the sandbox; broker is the capability surface (sealing here,
        //    sign/seal/fetch attach to the engine as host calls when wired).
        HostBroker broker = new HostBroker(alias, wkSeal);

        // Sealed inputs: if the input carries "bids_ct" (ECIES bundles encrypted
        // to THIS workload's attested key), decrypt in-loader and hand the JS
        // plaintext values. The signed transcript below still binds the
        // ORIGINAL ciphertext input — plaintexts never leave the device.
        byte[] jsInput = input;
        org.json.JSONObject inObj = null;
        try { inObj = new org.json.JSONObject(new String(input, "UTF-8")); }
        catch (org.json.JSONException ignored) {}
        if (inObj != null && inObj.has("bids_ct")) {
            org.json.JSONArray cts = inObj.getJSONArray("bids_ct");
            org.json.JSONArray bids = new org.json.JSONArray();
            for (int i = 0; i < cts.length(); i++) {
                org.json.JSONObject c = cts.getJSONObject(i);
                byte[] pt = eciesDecrypt(ks, alias,
                        hexToBytes(strip0x(c.getString("eph_spki_hex"))),
                        hexToBytes(strip0x(c.getString("nonce_hex"))),
                        hexToBytes(strip0x(c.getString("ct_hex"))));
                bids.put(Integer.parseInt(new String(pt, "UTF-8").trim()));
            }
            org.json.JSONObject jsObj = new org.json.JSONObject();
            jsObj.put("phase", inObj.optString("phase", "resolve"));
            jsObj.put("bids", bids);
            jsInput = jsObj.toString().getBytes("UTF-8");
        }

        byte[] output = WasmRuntime.runJs(engine, workload, jsInput);

        // 4. Sign the (workload, input, output) tuple with the challenge-bound key.
        byte[] transcript = concat(h, input, output);
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign((java.security.PrivateKey) ks.getKey(alias, null));
        sig.update(transcript);
        byte[] sigDer = sig.sign();

        // Outputs: cert chain (PEM) + a small JSON record.
        writePem(new File(dir, "workload.pem"), chain);
        String json = "{\n"
            + "  \"workloadId\": \"" + bytesToHex(h) + "\",\n"
            + "  \"nonce\": \"" + bytesToHex(nonce) + "\",\n"
            + "  \"input\": " + jsonStr(new String(input, "UTF-8")) + ",\n"
            + "  \"output\": " + jsonStr(new String(output, "UTF-8")) + ",\n"
            + "  \"transcriptSig\": \"" + bytesToHex(sigDer) + "\",\n"
            + "  \"alias\": \"" + alias + "\",\n"
            + "  \"strongbox\": " + strongBox + "\n}\n";
        try (FileOutputStream f = new FileOutputStream(new File(dir, "workload.json"))) {
            f.write(json.getBytes());
        }
        Log.i(TAG, "ran workload " + bytesToHex(h) + ", chain len " + chain.length);
    }

    private static void writePem(File out, Certificate[] chain) throws Exception {
        try (FileOutputStream f = new FileOutputStream(out)) {
            for (Certificate c : chain) {
                String b64 = Base64.getMimeEncoder(64, "\n".getBytes())
                        .encodeToString(c.getEncoded());
                f.write("-----BEGIN CERTIFICATE-----\n".getBytes());
                f.write(b64.getBytes());
                f.write("\n-----END CERTIFICATE-----\n".getBytes());
            }
        }
    }

    /** ECIES: ECDH(workload key, ephemeral) -> HKDF-SHA256 -> AES-256-GCM. */
    private static byte[] eciesDecrypt(KeyStore ks, String alias,
            byte[] ephSpki, byte[] nonce12, byte[] ct) throws Exception {
        java.security.PublicKey eph = java.security.KeyFactory.getInstance("EC")
            .generatePublic(new java.security.spec.X509EncodedKeySpec(ephSpki));
        javax.crypto.KeyAgreement ka =
            javax.crypto.KeyAgreement.getInstance("ECDH", "AndroidKeyStore");
        ka.init((java.security.PrivateKey) ks.getKey(alias, null));
        ka.doPhase(eph, true);
        byte[] key = hkdf32(ka.generateSecret(), "tee-interop/auction/v1".getBytes());
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        c.init(javax.crypto.Cipher.DECRYPT_MODE,
               new javax.crypto.spec.SecretKeySpec(key, "AES"),
               new javax.crypto.spec.GCMParameterSpec(128, nonce12));
        return c.doFinal(ct);
    }

    /** HKDF-SHA256 (salt=null, L=32): extract then single expand block. */
    private static byte[] hkdf32(byte[] ikm, byte[] info) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        mac.init(new javax.crypto.spec.SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info);
        mac.update((byte) 1);
        return mac.doFinal();
    }

    private static String strip0x(String s) { return s.startsWith("0x") ? s.substring(2) : s; }
    private static String orDefault(String s, String d) { return s == null ? d : s; }
    private static byte[] concat(byte[]... xs) {
        int n = 0; for (byte[] x : xs) n += x.length;
        byte[] o = new byte[n]; int i = 0;
        for (byte[] x : xs) { System.arraycopy(x, 0, o, i, x.length); i += x.length; }
        return o;
    }
    private static byte[] readAll(java.io.InputStream in) throws Exception {
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[8192]; int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n);
        in.close();
        return o.toByteArray();
    }
    private static String jsonStr(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c == '\n') b.append("\\n");
            else if (c == '\r') b.append("\\r");
            else if (c == '\t') b.append("\\t");
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
    private static String bytesToHex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x));
        return s.toString();
    }
    private static byte[] hexToBytes(String s) {
        int n = s.length()/2; byte[] o = new byte[n];
        for (int i = 0; i < n; i++) o[i] = (byte) Integer.parseInt(s.substring(2*i, 2*i+2), 16);
        return o;
    }
}
