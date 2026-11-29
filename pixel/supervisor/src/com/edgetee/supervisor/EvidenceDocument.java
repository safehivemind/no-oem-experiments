package com.edgetee.supervisor;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.util.Base64;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.SecureRandom;

/** Phone-generated, content-addressed preflight evidence. No network verdict is claimed. */
final class EvidenceDocument {
    static final String DOMAIN = "no-oem-pixel-preflight-v1";
    static final String GATEWAY = "https://%s.ipfs.dweb.link/";

    static final class Result {
        final File file;
        final String cid;
        final String url;
        final String posture;
        Result(File f, String c, String u, String p) {
            file = f; cid = c; url = u; posture = p;
        }
    }

    private EvidenceDocument() { }

    static Result create(Context ctx) throws Exception {
        ApplicationInfo ai = ctx.getApplicationInfo();
        boolean updated = (ai.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
        if (BuildFlags.REQUIRE_SYSTEM_INSTALL && (updated || !ai.sourceDir.startsWith("/system/")))
            throw new SecurityException("evidence generator is not running from measured /system code");

        String locked = SupervisorService.systemProperty("ro.boot.flash.locked");
        String bootState = SupervisorService.systemProperty("ro.boot.verifiedbootstate");
        String vbhash = SupervisorService.runningVbmetaDigest();
        String posture = "1".equals(locked) ? "locked" : "0".equals(locked) ? "unlocked" : "unknown";
        String deviceOwner = Boolean.toString(KioskPolicy.deviceOwner(ctx));
        String lockTask = Boolean.toString(KioskPolicy.active(ctx));
        String apkHash = hex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(
                new File(ai.sourceDir).toPath())));
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        String nonceHex = hex(nonce);

        String nodePem = SupervisorService.nodeChainPem(); // also provisions the node key
        String imgAlias = SupervisorService.imgKeyMint();
        byte[] nodePub = SupervisorService.pubDer(SupervisorService.NODE_ALIAS);
        byte[] imgPub = SupervisorService.pubDer(imgAlias);
        byte[] link = SupervisorService.imgLinkMessage(nodePub, imgPub, vbhash);
        byte[] linkSig = SupervisorService.signWithNodeKey(link);
        byte[] signed = new Canon().field(DOMAIN).field(nonce).field(locked)
                .field(bootState).field(vbhash).field(apkHash)
                .field(deviceOwner).field(lockTask).bytes();
        byte[] sig = SupervisorService.signWithNodeKey(signed);

        String json = "{\n"
                + "  \"domain\": \"" + DOMAIN + "\",\n"
                + "  \"status\": \"preflight_only\",\n"
                + "  \"policy_authority\": \"none\",\n"
                + "  \"online_action\": \"not_performed\",\n"
                + "  \"bootloader_locked\": \"" + escJson(locked) + "\",\n"
                + "  \"verified_boot_state\": \"" + escJson(bootState) + "\",\n"
                + "  \"device_owner\": \"" + deviceOwner + "\",\n"
                + "  \"lock_task_active\": \"" + lockTask + "\",\n"
                + "  \"vbmeta_digest\": \"" + escJson(vbhash) + "\",\n"
                + "  \"image_challenge_version\": \"2\",\n"
                + "  \"os_build_id\": \"" + escJson(Build.ID) + "\",\n"
                + "  \"os_incremental\": \"" + escJson(Build.VERSION.INCREMENTAL) + "\",\n"
                + "  \"supervisor_apk_sha256\": \"" + apkHash + "\",\n"
                + "  \"nonce_hex\": \"" + nonceHex + "\",\n"
                + "  \"signed_message_b64\": \"" + b64(signed) + "\",\n"
                + "  \"signature_der_b64\": \"" + b64(sig) + "\",\n"
                + "  \"image_link_message_b64\": \"" + b64(link) + "\",\n"
                + "  \"image_link_signature_der_b64\": \"" + b64(linkSig) + "\",\n"
                + "  \"node_pubkey_der_b64\": \"" + b64(nodePub) + "\",\n"
                + "  \"image_pubkey_der_b64\": \"" + b64(imgPub) + "\"\n"
                + "}\n";
        String imgPem = SupervisorService.chainPem(imgAlias);
        String html = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<meta name=\"robots\" content=\"noindex,nofollow\">"
                + "<title>No-OEM Pixel preflight</title><style>"
                + "body{font:16px/1.5 system-ui,sans-serif;max-width:850px;margin:auto;padding:24px;color:#163038;background:#eff6f3}"
                + "header,section{background:white;border-radius:18px;padding:24px;margin:16px 0}"
                + "header{background:#102d32;color:white}h1{font-size:48px;margin:0}"
                + "pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 monospace;background:#f2f5f4;padding:12px}"
                + "summary{cursor:pointer;font-weight:bold} .warn{color:#8a4d00;font-weight:bold}"
                + "</style></head><body><main><header><h1>No-OEM</h1>"
                + "<p>Pixel 6a · " + escHtml(posture) + " bootloader · preflight record</p></header>"
                + "<section><h2>What this contains</h2><p>A StrongBox node key signed the "
                + "recorded boot posture, image digest and APK hash. A current-image key is "
                + "linked to the node key. These fields are signed app observations; check "
                + "the certificate chains, attested boot state and expected image digest "
                + "independently before trusting them. Device-owner and lock-task fields "
                + "are app-reported, not hardware-attested.</p>"
                + "<p class=\"warn\">No light-client policy decision or online peer action "
                + "is included. This is not a completed paper run.</p></section>"
                + "<section><h2>Signed metadata</h2><pre id=\"record\">" + escHtml(json) + "</pre></section>"
                + "<section><details><summary>Current-image certificate chain (PEM)</summary><pre id=\"image-chain\">"
                + escHtml(imgPem) + "</pre></details><details><summary>Node certificate chain (PEM)"
                + "</summary><pre id=\"node-chain\">" + escHtml(nodePem) + "</pre></details></section>"
                + "</main></body></html>";
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > 1024 * 1024)
            throw new IllegalStateException("document exceeds the selected single-block CID profile");
        String cid = ContentId.rawCid(bytes);
        File dir = new File(ctx.getExternalFilesDir(null), "no-oem");
        if (!dir.exists() && !dir.mkdirs()) throw new IllegalStateException("cannot create " + dir);
        File file = new File(dir, cid + ".html");
        File tmp = new File(dir, cid + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(bytes);
            out.getFD().sync();
        }
        if (!tmp.renameTo(file)) throw new IllegalStateException("cannot commit " + file);
        return new Result(file, cid, String.format(java.util.Locale.ROOT, GATEWAY, cid), posture);
    }

    private static String b64(byte[] b) { return Base64.encodeToString(b, Base64.NO_WRAP); }
    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte v : b) s.append(String.format(java.util.Locale.ROOT, "%02x", v & 0xff));
        return s.toString();
    }
    private static String escJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r");
    }
    private static String escHtml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
