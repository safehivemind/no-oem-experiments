package com.edgetee.supervisor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Measure, then run.
 *
 * The module is data until its hash matches the one the signed snapshot authorises.
 * That ordering is the entire security property: dynamic code loading you hash and
 * authorise first is not the same thing as dynamic code loading you cannot see.
 *
 * It runs as JavaScript inside a fixed QuickJS engine compiled to wasm, interpreted by
 * Chicory. Nothing is JIT-compiled and no page is ever mapped writable-then-executable,
 * which is what makes this legal on a locked device at all.
 */
final class ModuleRunner {

    static String moduleId(byte[] moduleJs) throws Exception {
        return AppHash.hex(MessageDigest.getInstance("SHA-256").digest(moduleJs));
    }

    /** Throws unless the module is exactly the one authorised. Never returns a default. */
    static void requireAuthorised(byte[] moduleJs, String authorisedId) throws Exception {
        if (authorisedId == null || authorisedId.isEmpty())
            throw new SecurityException("no module authorised by the current snapshot");
        String actual = moduleId(moduleJs);
        if (!actual.equalsIgnoreCase(authorisedId))
            throw new SecurityException(
                    "module " + actual + " is not the authorised " + authorisedId);
    }

    static String run(byte[] engine, byte[] moduleJs, String factsJson) throws Exception {
        byte[] out = WasmRuntime.runJs(engine, moduleJs,
                factsJson.getBytes(StandardCharsets.UTF_8));
        return new String(out, StandardCharsets.UTF_8).trim();
    }

    /** Minimal field read — the verdict is machine-generated and single-level. */
    static String field(String json, String name) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + name + "\"\\s*:\\s*(?:\"([^\"]*)\"|(true|false))")
                .matcher(json);
        if (!m.find()) throw new IllegalArgumentException("verdict has no " + name + ": " + json);
        return m.group(1) != null ? m.group(1) : m.group(2);
    }
}
