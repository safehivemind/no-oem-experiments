package com.edgetee.supervisor;

import android.content.Context;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;

/**
 * The policy module on disk. Provisioned independently of the APK, which is the whole
 * point: the measured base stays fixed while policy ships at software cadence.
 *
 * Nothing here authenticates the module. It does not need to — the module is inert data
 * until ModuleRunner.requireAuthorised matches its hash against the signed snapshot.
 * Anyone may hand us a module; only the snapshot decides which one runs.
 */
public final class ModuleStore {

    static final String FILE = "module.js";

    public static byte[] load(Context ctx) {
        File f = new File(ctx.getFilesDir(), FILE);
        if (!f.exists())
            throw new IllegalStateException("no policy module provisioned at " + f);
        try {
            return Files.readAllBytes(f.toPath());
        } catch (Exception e) {
            throw new RuntimeException("unreadable policy module at " + f, e);
        }
    }

    public static String store(Context ctx, byte[] moduleJs) {
        File f = new File(ctx.getFilesDir(), FILE);
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(moduleJs);
            return ModuleRunner.moduleId(moduleJs);
        } catch (Exception e) {
            throw new RuntimeException("cannot store policy module", e);
        }
    }
}
