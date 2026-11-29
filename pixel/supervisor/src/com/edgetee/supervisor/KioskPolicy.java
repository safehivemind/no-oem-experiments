package com.edgetee.supervisor;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;

/** Android dedicated-device controls, kept separate from hardware boot state. */
final class KioskPolicy {
    private KioskPolicy() { }

    static boolean deviceOwner(Context ctx) {
        DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
        return dpm != null && dpm.isDeviceOwnerApp(ctx.getPackageName());
    }

    static void configure(Activity activity) {
        DevicePolicyManager dpm = activity.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !deviceOwner(activity)) return;
        ComponentName admin = new ComponentName(activity, DemoAdminReceiver.class);
        dpm.setLockTaskPackages(admin, new String[]{activity.getPackageName()});
        dpm.setLockTaskFeatures(admin, DevicePolicyManager.LOCK_TASK_FEATURE_NONE);
        IntentFilter home = new IntentFilter(Intent.ACTION_MAIN);
        home.addCategory(Intent.CATEGORY_HOME);
        home.addCategory(Intent.CATEGORY_DEFAULT);
        dpm.addPersistentPreferredActivity(admin, home,
                new ComponentName(activity, MainActivity.class));
        KeyguardManager keyguard = activity.getSystemService(KeyguardManager.class);
        if (dpm.isLockTaskPermitted(activity.getPackageName())
                && (keyguard == null || !keyguard.isKeyguardLocked()) && !active(activity))
            activity.startLockTask();
    }

    static boolean active(Context ctx) {
        ActivityManager am = ctx.getSystemService(ActivityManager.class);
        return am != null && am.getLockTaskModeState() == ActivityManager.LOCK_TASK_MODE_LOCKED;
    }
}
