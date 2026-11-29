package com.nooem.signprobe;

import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/** An ordinary app's direct Binder attempt against the installed supervisor. */
public final class SignProbeReceiver extends BroadcastReceiver {
    private static final String TAG = "NoOemSignProbe";

    @Override public void onReceive(Context context, Intent ignored) {
        PendingResult pending = goAsync();
        Context app = context.getApplicationContext();
        Intent service = new Intent();
        service.setComponent(new ComponentName("com.edgetee.supervisor",
                "com.edgetee.supervisor.SupervisorService"));
        ProbeConnection connection = new ProbeConnection(app, pending);
        try {
            if (!app.bindService(service, connection, Context.BIND_AUTO_CREATE)) {
                Log.i(TAG, "BIND_REFUSED");
                pending.finish();
            }
        } catch (Throwable error) {
            Log.i(TAG, "BIND_ERROR " + error.getClass().getName() + ": "
                    + error.getMessage());
            pending.finish();
        }
    }
}
