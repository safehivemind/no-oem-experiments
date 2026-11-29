package com.edgetee.supervisor;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Pure-Java app code identity. No Android imports: runs on the JVM under test. */
public final class AppHash {

    public static byte[] sha256(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[65536];
            for (int n; (n = in.read(buf)) > 0; ) md.update(buf, 0, n);
        }
        return md.digest();
    }

    /**
     * Identity over ALL code artifacts, not just base.apk.
     * Keyed by BASENAME, never full path: /data/app install dirs carry a random
     * segment, so a path-sensitive hash would change on every reinstall of
     * identical code. Sorted, so split ordering cannot alter the result.
     */
    public static byte[] ofCodePaths(List<File> paths) throws Exception {
        if (paths.isEmpty()) throw new IllegalArgumentException("no code paths");
        List<String> lines = new ArrayList<>();
        for (File f : paths) lines.add(f.getName() + ":" + hex(sha256(f)));
        Collections.sort(lines);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (String s : lines) md.update((s + "\n").getBytes("UTF-8"));
        return md.digest();
    }

    public static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    /** Encode a SHA-256 app identity for an Ethereum bytes32 ABI input. */
    public static String ethereumBytes32(byte[] digest) {
        if (digest == null || digest.length != 32)
            throw new IllegalArgumentException("app hash must be 32 bytes");
        return "0x" + hex(digest);
    }
}
