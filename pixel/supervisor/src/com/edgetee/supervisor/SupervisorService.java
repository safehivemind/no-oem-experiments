package com.edgetee.supervisor;

import android.app.Service;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.IBinder;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;
import org.json.JSONObject;

import java.io.File;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;

/**
 * The measured gate. Identifies its caller from kernel-supplied peer credentials,
 * hashes that caller's code, and signs only for hashes the allowlist admits.
 *
 * The evolving workload never holds the node key, so a bad update cannot widen
 * its own privilege.
 */
public class SupervisorService extends Service {

    static final String TAG = "EdgeTeeSup";
    static final String NODE_ALIAS = "edgetee-sup-node";
    static final String DOMAIN = "edgetee-supervisor-v1";
    static final String MODULE_DOMAIN = "edgetee-supervisor-v2";
    static final String IMG_LINK_DOMAIN = "edgetee-img-link-v1";

    private final SignBinder binder = new SignBinder(this);

    @Override public void onCreate() {
        super.onCreate();
        try {
            if (BuildFlags.REQUIRE_SYSTEM_INSTALL) requireMeasuredInstall();
            ProcessPeerKey.start();
        } catch (Exception error) {
            stopSelf();
            throw new SecurityException("cannot initialize measured peer process", error);
        }
    }

    @Override public IBinder onBind(Intent i) { return binder; }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        return START_STICKY;
    }

    /**
     * Refuse to run from anywhere but /system.
     *
     * Android's "updated system app" feature lets an APK with the same package name and
     * signing key, at a higher version code, be installed into /data — the /system copy
     * stays but the RUNNING process loads from /data. verifiedBootHash still reports the
     * unchanged image, so the measurement would silently stop describing the code that
     * actually runs, while looking exactly as trustworthy as before. Self-disable instead.
     *
     * Only meaningful once baked; harmless before that, which is why it ships in the
     * build that gets baked rather than a later one.
     */
    private void requireMeasuredInstall() {
        android.content.pm.ApplicationInfo ai = getApplicationInfo();
        boolean updated = (ai.flags
                & android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
        if (updated || !ai.sourceDir.startsWith("/system/"))
            throw new SecurityException("supervisor is running from " + ai.sourceDir
                    + " (updatedSystemApp=" + updated + "); verifiedBootHash does not"
                    + " cover this code, so it will not sign");
    }

    String adjudicate(int uid, String payload) throws Exception {
        if (BuildFlags.REQUIRE_SYSTEM_INSTALL) requireMeasuredInstall();
        String pkg = packageForUid(uid);
        byte[] appDigest = AppHash.ofCodePaths(codePaths(pkg));
        String appHash = AppHash.hex(appDigest);
        JSONObject verified = LightClientBridge.verifiedSigningPolicy(this,
                AppHash.ethereumBytes32(appDigest));
        JSONObject registry = verified.getJSONObject("app_registry");
        // Account and storage proofs alone cannot authorize an application signature.
        // The present JNI result deliberately reports peer_policy_verified=false,
        // so this fails closed until the final peer contract and proof layout land.
        PeerPolicyGate.require(
                verified.getBoolean("app_registry_proof_verified"),
                verified.getBoolean("peer_policy_verified"),
                verified.getBoolean("policy_verified"),
                registry.getBoolean("allowed"), registry.getString("module_id"),
                registry.getLong("epoch"),
                verified.getJSONObject("application").getLong("application_epoch"),
                verified.getLong("chain_id"),
                verified.getLong("block_age_seconds"));
        ChainClient.Policy chain = new ChainClient.Policy(registry.getBoolean("allowed"),
                registry.getString("module_id"), registry.getLong("epoch"));

        // Measure the policy module before it runs. If the verified chain names
        // no module, or names a different one, this throws.
        // The module lives in data, NOT in the APK: the point of the split is that policy
        // ships without rebuilding the thing that is measured. engine.wasm stays an asset
        // because it is part of the fixed base and must not change under us.
        byte[] moduleJs = ModuleStore.load(this);
        ModuleRunner.requireAuthorised(moduleJs, chain.moduleId);

        String facts = "{\"domain\":\"" + MODULE_DOMAIN + "\""
                + ",\"module_id\":\"" + ModuleRunner.moduleId(moduleJs) + "\""
                + ",\"module_epoch\":" + chain.epoch
                + ",\"caller_uid\":" + uid
                + ",\"caller_package\":\"" + pkg + "\""
                + ",\"caller_hash\":\"" + appHash + "\""
                + ",\"payload\":\"" + payload.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
                + ",\"policy_authority\":\"helios_finalized_proof_and_peer_policy\""
                + ",\"bootloader_locked\":"
                + !"0".equals(systemProperty("ro.boot.flash.locked"))
                + ",\"chain\":{\"allowed_app_hash\":" + chain.allowed
                + ",\"epoch\":" + chain.epoch + "}}";

        String verdict = ModuleRunner.run(readAsset("engine.wasm"), moduleJs, facts);
        boolean allow = "true".equals(ModuleRunner.field(verdict, "allow"));
        String reason = ModuleRunner.field(verdict, "reason");

        if (!allow) {
            Log.w(TAG, "REFUSED uid=" + uid + " pkg=" + pkg + " hash=" + appHash
                    + " reason=" + reason);
            return "{\"ok\":false,\"reason\":\"" + reason + "\",\"package\":\"" + pkg
                    + "\",\"app_hash\":\"" + appHash + "\",\"epoch\":" + chain.epoch
                    + ",\"module\":\"" + chain.moduleId + "\"}";
        }
        byte[] sig = sign(appHash, chain.epoch, payload);
        Log.i(TAG, "SIGNED pkg=" + pkg + " hash=" + appHash + " reason=" + reason
                + " module=" + chain.moduleId + " chain_epoch=" + chain.epoch);
        return "{\"ok\":true,\"package\":\"" + pkg + "\",\"app_hash\":\"" + appHash
                + "\",\"epoch\":" + chain.epoch
                + ",\"reason\":\"" + reason + "\""
                + ",\"module\":\"" + chain.moduleId + "\""
                + ",\"sig\":\"" + Base64.encodeToString(sig, Base64.NO_WRAP) + "\"}";
    }

    private byte[] readAsset(String name) throws Exception {
        try (java.io.InputStream in = getAssets().open(name)) {
            java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            for (int n; (n = in.read(buf)) > 0; ) b.write(buf, 0, n);
            return b.toByteArray();
        }
    }

    /**
     * uid -> package. A shared uid carrying several packages is ambiguous: we cannot
     * say which one is calling, so we refuse rather than guess.
     */
    String packageForUid(int uid) throws Exception {
        String[] pkgs = getPackageManager().getPackagesForUid(uid);
        if (pkgs == null || pkgs.length != 1)
            throw new SecurityException("uid " + uid + " maps to "
                    + (pkgs == null ? 0 : pkgs.length) + " packages; ambiguous caller");
        return pkgs[0];
    }

    /** Every code artifact, not just base.apk. */
    List<File> codePaths(String pkg) throws Exception {
        ApplicationInfo ai = getPackageManager().getApplicationInfo(pkg, 0);
        List<File> out = new ArrayList<>();
        out.add(new File(ai.sourceDir));
        if (ai.splitSourceDirs != null)
            for (String s : ai.splitSourceDirs) out.add(new File(s));
        return out;
    }

    private byte[] sign(String appHash, long epoch, String payload) throws Exception {
        return signWithNodeKey(message(appHash, epoch, payload));
    }

    /**
     * The node key lives here and only here. Everything that needs a hardware signature
     * — the gate, the capture transcript — comes through this method, so no other
     * component grows its own keystore access.
     */
    static byte[] signWithNodeKey(byte[] msg) throws Exception {
        Signature sg = Signature.getInstance("SHA256withECDSA");
        sg.initSign((PrivateKey) nodeKeyStore().getKey(NODE_ALIAS, null));
        sg.update(msg);
        return sg.sign();
    }

    /**
     * The key's own provenance: StrongBox-generated, non-exportable, chaining to Google's
     * attestation root. Without this a verifier has a signature from a public key of
     * merely asserted origin.
     *
     * KNOWN LIMITATION, stated in every output that carries this chain: the attestation
     * challenge burned into the leaf is the constant DOMAIN, fixed when the key was first
     * created, so the CERTIFICATE proves no freshness. Freshness instead comes from the
     * per-session challenge inside the signed message — see Transcript.headMessage.
     */
    static String nodeChainPem() throws Exception {
        StringBuilder sb = new StringBuilder();
        for (Certificate c : nodeKeyStore().getCertificateChain(NODE_ALIAS))
            sb.append("-----BEGIN CERTIFICATE-----\n")
              .append(Base64.encodeToString(c.getEncoded(), Base64.DEFAULT))
              .append("-----END CERTIFICATE-----\n");
        return sb.toString();
    }

    private static KeyStore nodeKeyStore() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias(NODE_ALIAS)) {
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(NODE_ALIAS,
                    KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(DOMAIN.getBytes("UTF-8"))
                    .setIsStrongBoxBacked(true)
                    .build();
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            kpg.initialize(spec);
            kpg.generateKeyPair();
            ks.load(null);
        }
        return ks;
    }

    /**
     * Canonical signed message — the verifier reconstructs this byte-for-byte.
     * Length-prefixed via Canon so no two field tuples collide.
     */
    static byte[] message(String appHash, long epoch, String payload) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(
            new Canon().field(DOMAIN).field(appHash).field(epoch).field(payload).bytes());
    }

    // --- Per-image alias: attests the boot at key generation ---

    /**
     * The digest of the image executing right now. The node key's RootOfTrust reports the
     * image it was MINTED under and never moves again (KeyStore keys can survive OTAs).
     * This property selects a new alias in the measured app; it does not establish that
     * an older alias is unusable after a different image boots.
     */
    static String systemProperty(String name) throws Exception {
        Class<?> sp = Class.forName("android.os.SystemProperties");
        return (String) sp.getMethod("get", String.class).invoke(null, name);
    }

    static String runningVbmetaDigest() throws Exception {
        String v = systemProperty("ro.boot.vbmeta.digest");
        if (v == null) throw new IllegalStateException("ro.boot.vbmeta.digest empty");
        if (v.startsWith("0x")) v = v.substring(2);
        if (!v.matches("[0-9a-fA-F]{64}"))
            throw new SecurityException("invalid running vbmeta digest");
        return v.toLowerCase(java.util.Locale.ROOT);
    }

    private static KeyStore androidKeyStore() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }

    /**
     * A StrongBox key minted under the running image has a certificate recording that
     * image's RootOfTrust. The measured app chooses a distinct alias for each digest,
     * lock state, and boot state. This selection rule is not a hardware restriction on
     * use of an already-created alias after another image boots. Returns the alias.
     */
    static synchronized String imgKeyMint() throws Exception {
        String vbhash = runningVbmetaDigest();
        String locked = systemProperty("ro.boot.flash.locked");
        String bootState = systemProperty("ro.boot.verifiedbootstate");
        if (!("0".equals(locked) || "1".equals(locked))
                || !("green".equals(bootState) || "yellow".equals(bootState)
                        || "orange".equals(bootState)))
            throw new SecurityException("unknown boot lock state");
        String alias = "img_" + vbhash + "_" + locked + "_" + bootState;
        KeyStore ks = androidKeyStore();
        if (!ks.containsAlias(alias)) {
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(alias,
                    KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    // Burn the running digest into the challenge too, so the cert is useless
                    // for any other image even before its RootOfTrust is read.
                    .setAttestationChallenge((vbhash + "/" + locked + "/" + bootState)
                            .getBytes("UTF-8"))
                    .setIsStrongBoxBacked(true)
                    .build();
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            kpg.initialize(spec);
            kpg.generateKeyPair();
            ks.load(null);
        }
        return alias;
    }

    static byte[] pubDer(String alias) throws Exception {
        return androidKeyStore().getCertificate(alias).getPublicKey().getEncoded();
    }

    static byte[] nodePublicPoint() throws Exception {
        return PixelProtocolV1.p256PublicPoint(
                nodeKeyStore().getCertificate(NODE_ALIAS).getPublicKey());
    }

    static byte[][] nodeChainDer() throws Exception {
        return certificateChainDer(nodeKeyStore(), NODE_ALIAS);
    }

    /** Each admission gets a distinct StrongBox key with its own signed mint-time posture. */
    static String mintFreshAdmissionImageKey(byte[] challenge) throws Exception {
        if (challenge == null || challenge.length != 32)
            throw new IllegalArgumentException("fresh admission challenge must be bytes32");
        String alias = "admission_" + java.util.UUID.randomUUID();
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge.clone())
                .setIsStrongBoxBacked(true)
                .build();
        KeyPairGenerator generator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        generator.initialize(spec);
        generator.generateKeyPair();
        return alias;
    }

    static byte[] admissionImagePublicPoint(String alias) throws Exception {
        if (alias == null || !alias.startsWith("admission_"))
            throw new SecurityException("not an admission image key");
        return PixelProtocolV1.p256PublicPoint(
                androidKeyStore().getCertificate(alias).getPublicKey());
    }

    static byte[][] admissionImageChainDer(String alias) throws Exception {
        if (alias == null || !alias.startsWith("admission_"))
            throw new SecurityException("not an admission image key");
        return certificateChainDer(androidKeyStore(), alias);
    }

    static byte[] signWithAdmissionImageKey(String alias, byte[] message) throws Exception {
        if (alias == null || !alias.startsWith("admission_"))
            throw new SecurityException("not an admission image key");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign((PrivateKey) androidKeyStore().getKey(alias, null));
        signer.update(message);
        return signer.sign();
    }

    static void deleteAdmissionImageKey(String alias) throws Exception {
        if (alias == null || !alias.startsWith("admission_"))
            throw new SecurityException("not an admission image key");
        androidKeyStore().deleteEntry(alias);
    }

    static byte[] imagePublicPoint() throws Exception {
        return PixelProtocolV1.p256PublicPoint(
                androidKeyStore().getCertificate(imgKeyMint()).getPublicKey());
    }

    /** The admitted identity is selected by the measured image and lock state. */
    static byte[] admissionNodePublicPoint() throws Exception {
        return imagePublicPoint();
    }

    /** Re-admission after each process start is established only from finalized state. */
    static byte[] confirmProcessPeerAdmission(android.content.Context context) throws Exception {
        byte[] nodeSubject = Keccak256.digest(admissionNodePublicPoint());
        byte[] member = Keccak256.digest(java.nio.ByteBuffer.allocate(64)
                .put(PixelProtocolV1.PIXEL_CATEGORY).put(nodeSubject).array());
        org.json.JSONObject result = LightClientBridge.verifiedPeerPolicy(context,
                "0x" + PixelProtocolV1.toHex(member),
                "0x" + PixelProtocolV1.toHex(PixelProtocolV1.PIXEL_CATEGORY));
        byte[] storedHash = PixelProtocolV1.hex(result.getJSONObject("peer")
                .getString("session_key_hash").substring(2));
        ProcessPeerKey.markAdmitted(member, storedHash);
        return member;
    }

    static byte[][] admissionNodeChainDer() throws Exception {
        return imageChainDer();
    }

    static byte[] signWithAdmissionNodeKey(byte[] message) throws Exception {
        return signWithImageKey(message);
    }

    static byte[] signWithImageKey(byte[] message) throws Exception {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign((PrivateKey) androidKeyStore().getKey(imgKeyMint(), null));
        signer.update(message);
        return signer.sign();
    }

    static byte[][] imageChainDer() throws Exception {
        return certificateChainDer(androidKeyStore(), imgKeyMint());
    }

    private static byte[][] certificateChainDer(KeyStore store, String alias) throws Exception {
        Certificate[] chain = store.getCertificateChain(alias);
        if (chain == null || chain.length < 2)
            throw new SecurityException("current-image StrongBox chain unavailable");
        byte[][] der = new byte[chain.length][];
        for (int i = 0; i < chain.length; i++) der[i] = chain[i].getEncoded();
        return der;
    }

    static String chainPem(String alias) throws Exception {
        StringBuilder sb = new StringBuilder();
        for (Certificate c : androidKeyStore().getCertificateChain(alias))
            sb.append("-----BEGIN CERTIFICATE-----\n")
              .append(Base64.encodeToString(c.getEncoded(), Base64.DEFAULT))
              .append("-----END CERTIFICATE-----\n");
        return sb.toString();
    }

    /**
     * The bytes the NODE key signs to bind stable identity to a live-image key: a verifier
     * gets both a persistent group identity (the node key) and hardware proof of the
     * image at key generation (the image key's RootOfTrust). Raw Canon bytes, not
     * pre-hashed — SHA256withECDSA hashes on signing, same as headMessage.
     */
    static byte[] imgLinkMessage(byte[] nodePubDer, byte[] imgPubDer, String vbhash) {
        return new Canon().field(IMG_LINK_DOMAIN).field(nodePubDer).field(imgPubDer)
                .field(vbhash).bytes();
    }
}
