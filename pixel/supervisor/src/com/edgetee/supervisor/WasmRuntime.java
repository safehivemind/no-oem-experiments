package com.edgetee.supervisor;

import com.dylibso.chicory.runtime.ImportValues;
import com.dylibso.chicory.runtime.Instance;
import com.dylibso.chicory.wasm.Parser;
import com.dylibso.chicory.wasi.WasiOptions;
import com.dylibso.chicory.wasi.WasiPreview1;
import com.dylibso.chicory.wasi.WasiPreview1_ModuleFactory;
import com.dylibso.chicory.wasi.WasiExitException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * The fixed WASM execution engine — the measured TCB.
 *
 * Two layers run as DATA, never as OS-executed native code:
 *   1. {@code engine.wasm} — a QuickJS interpreter compiled to wasm32-wasi
 *      (no SIMD), bundled read-only in the APK (covered by verifiedBootHash).
 *   2. the workload {@code W} — a raw .js file pushed at runtime.
 * Chicory (a pure-JVM wasm interpreter) interprets the engine, which interprets
 * the JS. Nothing is JIT'd or exec'd from writable memory, so this runs on a
 * locked GrapheneOS device. The workload's id is {@code sha256(W)} — the JS
 * itself, not a toolchain artifact.
 *
 * The engine exposes exactly two host calls to the workload (its whole ABI):
 *   readInput() -> the host input (delivered on stdin)
 *   print(...)  -> output (collected from stdout)
 * No ambient filesystem/sockets/clock reach the JS. Capability host calls
 * (sign/seal/fetch via {@link HostBroker}) attach here as additional engine
 * imports when a workload needs them.
 */
public final class WasmRuntime {
    private WasmRuntime() {}

    /** Run workload JS under the engine; return stdout bytes. Throws on JS error. */
    public static byte[] runJs(byte[] engine, byte[] workloadJs, byte[] input) throws Exception {
        Path dir = Files.createTempDirectory("wk");
        Path js = dir.resolve("workload.js");
        Files.write(js, workloadJs);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            WasiOptions opts = WasiOptions.builder()
                .withStdin(new ByteArrayInputStream(input))
                .withStdout(out).withStderr(err)
                .withArguments(List.of("engine", "/work/workload.js"))
                .withDirectory("/work", dir)
                .build();
            try (WasiPreview1 wasi = WasiPreview1.builder().withOptions(opts).build()) {
                ImportValues iv = ImportValues.builder()
                    .addFunction(WasiPreview1_ModuleFactory.toHostFunctions(wasi)).build();
                Instance ins = Instance.builder(Parser.parse(engine))
                    .withImportValues(iv).withStart(false).build();
                try {
                    ins.export("_start").apply();
                } catch (WasiExitException e) {
                    if (e.exitCode() != 0)
                        throw new RuntimeException("workload exit " + e.exitCode()
                            + "\n" + err.toString());
                }
            }
            if (err.size() > 0)
                throw new RuntimeException("workload stderr:\n" + err.toString());
            return out.toByteArray();
        } finally {
            Files.deleteIfExists(js);
            Files.deleteIfExists(dir);
        }
    }
}
