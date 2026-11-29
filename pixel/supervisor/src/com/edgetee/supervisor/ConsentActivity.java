package com.edgetee.supervisor;

import android.app.Activity;
import android.content.Intent;
import android.media.projection.MediaProjectionManager;
import android.os.Bundle;

/**
 * Owns the MediaProjection consent step so the projection token never passes through
 * the companion app. The companion may ask for a recording; only the supervisor ever
 * holds the capability.
 *
 * With a rebuilt OS and our own platform key this activity disappears entirely —
 * MANAGE_MEDIA_PROJECTION is protectionLevel "signature", so a platform-signed
 * supervisor starts capture with no dialog at all.
 */
public class ConsentActivity extends Activity {

    static final int REQ = 1;
    private String by;
    private Intent pending;
    private int budget;
    private String challenge;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        by = getIntent().getStringExtra(CaptureService.EXTRA_BY);
        budget = getIntent().getIntExtra(CaptureService.EXTRA_FRAMES, 20);
        challenge = getIntent().getStringExtra(CaptureService.EXTRA_CHALLENGE);
        startActivityForResult(getSystemService(MediaProjectionManager.class)
                .createScreenCaptureIntent(), REQ);
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != REQ) return;
        if (res != RESULT_OK)
            throw new SecurityException("screen capture consent refused");
        Intent i = new Intent(this, CaptureService.class)
                .putExtra(CaptureService.EXTRA_RESULT, data)
                .putExtra(CaptureService.EXTRA_BY, by)
                .putExtra(CaptureService.EXTRA_FRAMES, budget)
                .putExtra(CaptureService.EXTRA_CHALLENGE, challenge);
        startForegroundService(i);
        finish();
    }
}
