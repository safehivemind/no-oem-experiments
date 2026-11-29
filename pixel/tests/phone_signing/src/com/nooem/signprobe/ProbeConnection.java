package com.nooem.signprobe;

import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.os.Parcel;
import android.util.Log;

/** Top-level class avoids the old D8 nestmate compiler bug. */
final class ProbeConnection implements ServiceConnection {
    private final Context app;
    private final BroadcastReceiver.PendingResult pending;

    ProbeConnection(Context app, BroadcastReceiver.PendingResult pending) {
        this.app = app;
        this.pending = pending;
    }

    @Override public void onServiceConnected(ComponentName name, IBinder binder) {
        Parcel request = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            request.writeString("malicious-unprefixed-canary-request");
            boolean handled = binder.transact(IBinder.FIRST_CALL_TRANSACTION, request, reply, 0);
            if (!handled || reply.dataSize() == 0) {
                Log.i("NoOemSignProbe", "NO_REPLY handled=" + handled);
                return;
            }
            Log.i("NoOemSignProbe", "RESULT " + reply.readString());
        } catch (Throwable error) {
            Log.i("NoOemSignProbe", "REJECTED " + error.getClass().getName() + ": "
                    + error.getMessage());
        } finally {
            request.recycle();
            reply.recycle();
            app.unbindService(this);
            pending.finish();
        }
    }

    @Override public void onServiceDisconnected(ComponentName name) {
        Log.i("NoOemSignProbe", "DISCONNECTED " + name);
    }
}
