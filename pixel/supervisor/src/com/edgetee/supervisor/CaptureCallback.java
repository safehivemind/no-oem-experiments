package com.edgetee.supervisor;

import android.media.projection.MediaProjection;

/** Top-level: this build's d8 crashes on JDK 21 nestmate attributes. */
final class CaptureCallback extends MediaProjection.Callback {

    private final CaptureService svc;

    CaptureCallback(CaptureService svc) { this.svc = svc; }

    /** Fires when the user or the system stops projection — recorded, never silent. */
    @Override public void onStop() {
        try {
            svc.finish("projection_stopped_by_user_or_system");
        } catch (Exception e) {
            throw new RuntimeException("could not close transcript on stop", e);
        }
    }
}
