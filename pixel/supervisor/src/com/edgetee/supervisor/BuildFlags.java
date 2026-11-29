package com.edgetee.supervisor;

/**
 * Build-time posture. Flipped to true for the image that gets baked into /system.
 *
 * It is a constant, not a setting: a runtime toggle for "am I allowed to run unmeasured"
 * would be exactly the switch an attacker wants, and it would live in /data where the
 * measurement cannot reach it.
 */
final class BuildFlags {
    static final boolean REQUIRE_SYSTEM_INSTALL = true;   // true in the baked build
}
