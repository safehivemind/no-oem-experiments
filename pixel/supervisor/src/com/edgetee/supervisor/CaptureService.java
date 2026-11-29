package com.edgetee.supervisor;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.PixelFormat;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.os.IBinder;
import android.provider.Settings;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.WindowManager;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Captures the screen and binds every frame to what the OS knew at that instant:
 * which package was in the foreground, and whether anything could have been drawn
 * over it or injected into it.
 *
 * The pixels alone prove nothing — a genuine app with a transparent overlay on top
 * looks identical to a genuine app. The overlay and accessibility fields are what
 * make the recording evidence rather than a picture.
 */
public class CaptureService extends Service {

    static final String TAG = SupervisorService.TAG;
    static final String CHANNEL = "edgetee-capture";
    public static final String EXTRA_RESULT = "result";
    public static final String EXTRA_BY = "by_app_hash";
    public static final String EXTRA_FRAMES = "frames";
    public static final String EXTRA_CHALLENGE = "challenge";

    private MediaProjection projection;
    private VirtualDisplay display;
    private ImageReader reader;
    private Transcript transcript;
    private File outDir;
    private int frames;
    private int budget = 20;
    private String challenge;
    private String session;
    private boolean finished;

    @Override public IBinder onBind(Intent i) { return null; }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        try {
            foreground();
            start(intent);
        } catch (Exception e) {
            throw new RuntimeException("capture failed to start", e);
        }
        return START_NOT_STICKY;
    }

    private void foreground() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(
                CHANNEL, "EdgeTee capture", NotificationManager.IMPORTANCE_LOW));
        // Declare the type EXPLICITLY. The 2-arg form infers it from the manifest, which
        // is not sufficient for mediaProjection on current builds.
        startForeground(1, new Notification.Builder(this, CHANNEL)
                .setContentTitle("EdgeTee attested capture")
                .setSmallIcon(android.R.drawable.presence_video_online)
                .build(),
                android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION);
    }

    private void start(Intent intent) throws Exception {
        // The system aborts a projection outright when the device is locked —
        // MediaProjectionManagerService.notifyVirtualDisplayCreated() calls
        // stop(StopReason.STOP_DEVICE_LOCKED) and the virtual display never turns on, so
        // every frame arrives null and the recording is silently empty. Fail loudly here
        // rather than produce a signed transcript of nothing.
        if (getSystemService(android.app.KeyguardManager.class).isKeyguardLocked())
            throw new IllegalStateException(
                    "device is locked; MediaProjection would be aborted (STOP_DEVICE_LOCKED)."
                    + " Unlock the screen before starting a capture.");

        Intent result = intent.getParcelableExtra(EXTRA_RESULT);
        String by = intent.getStringExtra(EXTRA_BY);
        budget = intent.getIntExtra(EXTRA_FRAMES, 20);
        // Required, not defaulted: the signature over the finished head is only fresh
        // because it covers a challenge the verifier chose. No challenge, no session.
        challenge = intent.getStringExtra(EXTRA_CHALLENGE);
        if (challenge == null || challenge.isEmpty())
            throw new IllegalArgumentException("capture requires a verifier challenge");
        long now = System.currentTimeMillis();
        session = "cap-" + now;

        outDir = new File(getExternalFilesDir(null), session);
        outDir.mkdirs();
        transcript = new Transcript(session, now);
        transcript.action(now, by == null ? "unknown" : by, "start_capture", session);

        DisplayMetrics m = new DisplayMetrics();
        getSystemService(WindowManager.class).getDefaultDisplay().getRealMetrics(m);
        int w = m.widthPixels / 2, h = m.heightPixels / 2;

        reader = ImageReader.newInstance(w, h, PixelFormat.RGBA_8888, 4);
        projection = getSystemService(MediaProjectionManager.class)
                .getMediaProjection(android.app.Activity.RESULT_OK, result);
        projection.registerCallback(new CaptureCallback(this), null);
        display = projection.createVirtualDisplay(session, w, h, m.densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                reader.getSurface(), null, null);

        Log.i(TAG, "capture started " + w + "x" + h + " -> " + outDir);
        new Thread(this::pump, "capture").start();
    }

    private void pump() {
        try {
            for (int i = 0; i < budget; i++) {
                Thread.sleep(700);
                grab();
            }
            finish("frame_budget_reached");
        } catch (Exception e) {
            throw new RuntimeException("capture pump died", e);
        }
    }

    private void grab() throws Exception {
        Image img = reader.acquireLatestImage();
        if (img == null) {
            // Never return silently: a skipped interval leaves a hole in the transcript with
            // nothing explaining it, which is exactly the silent absence the record must not
            // contain. We saw nothing, so say we saw nothing.
            transcript.blind(System.currentTimeMillis(), foregroundPackage(), "no_frame_available");
            return;
        }
        try {
            Image.Plane p = img.getPlanes()[0];
            int stride = p.getRowStride() / p.getPixelStride();
            Bitmap bmp = Bitmap.createBitmap(stride, img.getHeight(), Bitmap.Config.ARGB_8888);
            bmp.copyPixelsFromBuffer(p.getBuffer());
            ByteArrayOutputStream png = new ByteArrayOutputStream();
            bmp.compress(Bitmap.CompressFormat.PNG, 100, png);
            byte[] bytes = png.toByteArray();

            long t = System.currentTimeMillis();
            String fg = foregroundPackage();
            double blank = blankFraction(bmp);
            if (blank >= 0.92) {
                transcript.blind(t, fg,
                        "no_visible_content:" + Math.round(blank * 100) + "pct_dark");
                Log.w(TAG, "blind frame at " + t + " — " + Math.round(blank * 100)
                        + "% dark, likely FLAG_SECURE");
                return;
            }
            transcript.frame(t, bytes, fg, overlayCapableApps(), accessibility(),
                    signerOf(fg), sourceOf(fg));
            try (FileOutputStream out = new FileOutputStream(
                    new File(outDir, String.format("frame-%03d.png", frames++)))) {
                out.write(bytes);
            }
        } finally {
            img.close();
        }
    }

    /**
     * What fraction of the screen carried no visible content.
     *
     * Measured empirically: a FLAG_SECURE window composites as solid black, but the
     * status bar and navigation bar keep rendering — clock, the recording chip, battery.
     * So a whole-frame "is it all black" test never fires on the case that matters. The
     * blanked region is the overwhelming majority of the frame, so measure the share.
     *
     * A genuinely dark screen is indistinguishable from a blanked one here, and both are
     * reported as "we saw nothing" rather than guessed at.
     */
    private static double blankFraction(Bitmap b) {
        int w = b.getWidth(), h = b.getHeight(), step = Math.max(1, Math.min(w, h) / 48);
        int total = 0, dark = 0;
        for (int y = 0; y < h; y += step) {
            for (int x = 0; x < w; x += step) {
                int p = b.getPixel(x, y);
                total++;
                if (((p >> 16) & 0xff) <= 12 && ((p >> 8) & 0xff) <= 12 && (p & 0xff) <= 12)
                    dark++;
            }
        }
        return total == 0 ? 0.0 : (double) dark / total;
    }

    /**
     * Sideloaded, this needs the GET_USAGE_STATS appop granted over adb. A supervisor
     * baked into /system reads the window state directly and does not need the shim.
     */
    private String foregroundPackage() {
        long now = System.currentTimeMillis();
        UsageEvents ev = getSystemService(UsageStatsManager.class)
                .queryEvents(now - 60_000, now);
        String last = "unknown";
        UsageEvents.Event e = new UsageEvents.Event();
        while (ev.hasNextEvent()) {
            ev.getNextEvent(e);
            if (e.getEventType() == UsageEvents.Event.ACTIVITY_RESUMED) last = e.getPackageName();
        }
        return last;
    }

    /**
     * SHA-256 (hex) of the foreground app's signing certificate. This is what upgrades the
     * foreground field from a NAME to an IDENTITY: the name says a package called itself
     * com.ally.MobileBanking, this says the code on screen was signed by that key — a
     * repackaged APK reusing the name has a different signer and is caught here. Read by
     * the measured supervisor, so it is only as trustworthy as the boot measurement above it.
     */
    private String signerOf(String pkg) {
        if (pkg == null || "unknown".equals(pkg)) return "unknown";
        try {
            android.content.pm.SigningInfo si = getPackageManager().getPackageInfo(
                    pkg, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES).signingInfo;
            if (si == null) return "unsigned";
            android.content.pm.Signature[] sigs = si.hasMultipleSigners()
                    ? si.getApkContentsSigners() : si.getSigningCertificateHistory();
            if (sigs == null || sigs.length == 0) return "unsigned";
            return AppHash.hex(MessageDigest.getInstance("SHA-256").digest(sigs[0].toByteArray()));
        } catch (Exception e) {
            return "unknown";
        }
    }

    /**
     * Where the foreground app's code lives. A /system app is covered by verifiedBootHash;
     * a /data app is not, so the signer above is the only thing tying it down. A verifier
     * needs to know which, and must not read a /data app's signer as a measured fact.
     */
    private String sourceOf(String pkg) {
        if (pkg == null || "unknown".equals(pkg)) return "unknown";
        try {
            return (getPackageManager().getApplicationInfo(pkg, 0).flags
                    & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 ? "system" : "data";
        } catch (Exception e) {
            return "unknown";
        }
    }

    /**
     * How many OTHER apps currently HOLD (not merely request) SYSTEM_ALERT_WINDOW —
     * i.e. how many could have painted over what we captured.
     *
     * This is a CAPABILITY count, not a detection: it does not say an overlay was on
     * screen, only that N apps were able to put one there. Settings.canDrawOverlays()
     * would be worse than useless here — it reports OUR OWN permission, not the
     * attacker's, so it answers a question nobody asked while looking like it answers
     * this one. Actually enumerating on-screen windows needs the privileged build.
     */
    private int overlayCapableApps() {
        int n = 0;
        for (android.content.pm.PackageInfo pi : getPackageManager()
                .getInstalledPackages(android.content.pm.PackageManager.GET_PERMISSIONS)) {
            if (pi.requestedPermissions == null || pi.requestedPermissionsFlags == null) continue;
            if (getPackageName().equals(pi.packageName)) continue;
            for (int i = 0; i < pi.requestedPermissions.length; i++) {
                if (!"android.permission.SYSTEM_ALERT_WINDOW".equals(pi.requestedPermissions[i])) continue;
                boolean granted = (pi.requestedPermissionsFlags[i]
                        & android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
                if (granted) n++;
            }
        }
        return n;
    }

    /** An accessibility service can inject UI the pixels cannot distinguish from real. */
    private String accessibility() {
        String s = Settings.Secure.getString(getContentResolver(),
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        return s == null || s.isEmpty() ? "none" : s;
    }

    /**
     * Closes the chain and makes the record hardware-backed: the head is signed by the
     * StrongBox node key over canonical, domain-separated bytes, and the key's own
     * attestation chain is written beside it. Everything a verifier needs is in this
     * directory; nothing else has to be trusted.
     *
     * Runs exactly once per session: the head that is signed must be the head the
     * transcript ends on, or the record verifies against nothing.
     */
    synchronized void finish(String reason) throws Exception {
        // Stopping the projection makes the system call us back on another thread. Both
        // calls used to run: the transcript grew a second, false gap while the signature
        // was taken over the first head, and the two disagreed. First reason wins — it is
        // the true cause; anything after it is the consequence.
        if (finished) return;
        finished = true;
        long t = System.currentTimeMillis();
        transcript.gap(t, reason, "supervisor");
        if (display != null) display.release();
        if (projection != null) projection.stop();

        byte[] head = transcript.head();
        byte[] signed = transcript.headMessage(challenge);
        byte[] sig = SupervisorService.signWithNodeKey(signed);

        // Per-image key + link. chain.pem's RootOfTrust reports the image the NODE key was
        // born under (frozen); img_chain.pem reports the image running NOW, and the node key
        // signs a link over both public keys so a verifier can insist the two are the same.
        String vbhash = SupervisorService.runningVbmetaDigest();
        String imgAlias = SupervisorService.imgKeyMint();
        byte[] nodePub = SupervisorService.pubDer(SupervisorService.NODE_ALIAS);
        byte[] imgPub = SupervisorService.pubDer(imgAlias);
        byte[] linkMsg = SupervisorService.imgLinkMessage(nodePub, imgPub, vbhash);
        byte[] linkSig = SupervisorService.signWithNodeKey(linkMsg);

        write("transcript.json", transcript.toJson().getBytes(StandardCharsets.UTF_8));
        write("head.txt", AppHash.hex(head).getBytes(StandardCharsets.UTF_8));
        write("head.signed", signed);
        write("head.sig", sig);
        write("chain.pem", SupervisorService.nodeChainPem().getBytes(StandardCharsets.UTF_8));
        write("img_chain.pem", SupervisorService.chainPem(imgAlias).getBytes(StandardCharsets.UTF_8));
        write("link.signed", linkMsg);
        write("link.sig", linkSig);
        write("attestation.json", ("{\"domain\":\"" + Transcript.HEAD_DOMAIN
                + "\",\"session\":\"" + session + "\",\"challenge\":\"" + challenge
                + "\",\"head\":\"" + AppHash.hex(head) + "\",\"alg\":\"SHA256withECDSA\""
                + ",\"sig\":\"" + b64(sig)
                + "\",\"img\":{\"vbmeta_digest\":\"" + vbhash + "\""
                + ",\"link_domain\":\"" + SupervisorService.IMG_LINK_DOMAIN + "\""
                + ",\"link_alg\":\"SHA256withECDSA\""
                + ",\"node_pubkey\":\"" + b64(nodePub) + "\""
                + ",\"img_pubkey\":\"" + b64(imgPub) + "\""
                + ",\"link_sig\":\"" + b64(linkSig) + "\"}"
                + ",\"limitation\":\"the node key's attestation challenge is the constant '"
                + SupervisorService.DOMAIN + "', fixed at key creation, so chain.pem proves"
                + " StrongBox provenance and boot state but NOT freshness; freshness comes"
                + " only from the session challenge inside head.signed. The running image is"
                + " proven separately by img_chain.pem, bound to the node key via link.sig\"}")
                .getBytes(StandardCharsets.UTF_8));

        Log.i(TAG, "capture done frames=" + frames + " head=" + AppHash.hex(head)
                + " signed=" + signed.length + "B sig=" + sig.length + "B dir=" + outDir);
        stopSelf();
    }

    private static String b64(byte[] b) {
        return android.util.Base64.encodeToString(b, android.util.Base64.NO_WRAP);
    }

    private void write(String name, byte[] b) throws Exception {
        try (FileOutputStream out = new FileOutputStream(new File(outDir, name))) {
            out.write(b);
        }
    }
}
