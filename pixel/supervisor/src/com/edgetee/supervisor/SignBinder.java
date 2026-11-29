package com.edgetee.supervisor;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import android.util.Log;

/**
 * Binder, not an abstract LocalSocket. Android gives each app its own SELinux MLS
 * categories, so a cross-app connectto on a unix socket is denied outright — verified
 * on device: untrusted_app:c39 -> untrusted_app:c38, { connectto } denied. Binder is
 * the sanctioned channel, and Binder.getCallingUid() carries the same kernel-supplied,
 * unspoofable caller identity that getPeerCredentials would have given us.
 *
 * Top-level rather than nested: this build's d8 (R8 8.2.2-dev) crashes on the nestmate
 * attributes JDK 21 emits for inner classes.
 */
final class SignBinder extends Binder {

    static final int TX_SIGN = IBinder.FIRST_CALL_TRANSACTION;

    private final SupervisorService svc;

    SignBinder(SupervisorService svc) { this.svc = svc; }

    @Override
    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
            throws RemoteException {
        if (code != TX_SIGN) return super.onTransact(code, data, reply, flags);
        int uid = Binder.getCallingUid();
        String payload = data.readString();
        try {
            reply.writeString(svc.adjudicate(uid, payload == null ? "" : payload));
        } catch (Exception | LinkageError e) {
            // Binder cannot marshal this arbitrary exception back to a caller.
            // Return an explicit refusal so absence of a signature is observable.
            String reason = e instanceof SecurityException ? "security_gate"
                    : e instanceof IllegalStateException ? "proof_unavailable"
                    : e instanceof IllegalArgumentException ? "invalid_request"
                    : "internal_error";
            Log.w(SupervisorService.TAG, "REFUSED uid=" + uid + " reason=" + reason, e);
            reply.writeString("{\"ok\":false,\"reason\":\"" + reason + "\"}");
        }
        return true;
    }
}
