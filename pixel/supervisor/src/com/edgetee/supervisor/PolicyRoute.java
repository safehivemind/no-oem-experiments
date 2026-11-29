package com.edgetee.supervisor;

/** Explicit authority selection while the Android Helios integration is built. */
public final class PolicyRoute {
    private PolicyRoute() { }

    public static boolean rpcRehearsalAllowed(boolean bootloaderLocked) {
        return !bootloaderLocked;
    }
}
