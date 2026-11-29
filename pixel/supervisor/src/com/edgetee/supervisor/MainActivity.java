package com.edgetee.supervisor;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.graphics.Color;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.WebView;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/** The visible No-OEM preflight screen. Module delivery still grants no authority. */
public class MainActivity extends Activity {
    private TextView status;
    private TextView finality;
    private WebView qr;
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final Runnable kioskRetry = this::ensureKiosk;
    private volatile boolean stopped;
    private String baseStatus = "Preflight only · no light-client policy decision or online action yet";
    private String kioskStatus = "";

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        String module = getIntent().getStringExtra("module_b64");
        if (module != null) ModuleStore.store(this, Base64.decode(module, Base64.URL_SAFE));
        startService(new Intent(this, SupervisorService.class));
        startService(new Intent(this, PeerTransportService.class));
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.rgb(14, 43, 49));
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(32, 48, 32, 32);
        column.setBackgroundColor(Color.rgb(14, 43, 49));
        scroll.addView(column);
        TextView title = new TextView(this);
        title.setText("No-OEM");
        title.setTextSize(46);
        title.setTextColor(Color.WHITE);
        column.addView(title);
        finality = new TextView(this);
        finality.setText("Sepolia finalized block: awaiting on-device verification");
        finality.setTextSize(18);
        finality.setTextColor(Color.rgb(158, 226, 210));
        finality.setPadding(0, 12, 0, 12);
        column.addView(finality);
        status = new TextView(this);
        renderStatus();
        status.setTextColor(Color.WHITE);
        status.setTextSize(17);
        Button build = new Button(this);
        build.setText("Generate phone evidence and CID");
        qr = new WebView(this);
        qr.getSettings().setJavaScriptEnabled(true);
        qr.setVisibility(WebView.GONE);
        int qrHeight = Math.round(290 * getResources().getDisplayMetrics().density);
        column.addView(qr, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, qrHeight));
        column.addView(build);
        String admissionMode = getIntent().getStringExtra("admission_mode");
        Button admission = null;
        if ("prepare".equals(admissionMode) || "confirm".equals(admissionMode)
                || "confirm_bootstrap".equals(admissionMode)) {
            admission = new Button(this);
            admission.setText("prepare".equals(admissionMode)
                    ? "Prepare DemoV1 transaction proof"
                    : "confirm_bootstrap".equals(admissionMode)
                    ? "Confirm finalized scope bootstrap"
                    : "Confirm finalized Pixel admission");
            column.addView(admission);
        }
        column.addView(status);
        setContentView(scroll);
        refreshFinality();
        build.setOnClickListener(v -> {
            build.setEnabled(false);
            baseStatus = "Generating StrongBox certificates and signed file…";
            renderStatus();
            new Thread(() -> {
                try {
                    EvidenceDocument.Result result = EvidenceDocument.create(this);
                    runOnUiThread(() -> showResult(result));
                } catch (Exception e) {
                    runOnUiThread(() -> {
                        baseStatus = "Evidence generation failed: " + e;
                        renderStatus();
                    });
                } finally {
                    runOnUiThread(() -> build.setEnabled(true));
                }
            }).start();
        });
        if (admission != null) {
            final Button admissionButton = admission;
            admissionButton.setOnClickListener(v -> {
                admissionButton.setEnabled(false);
                baseStatus = "prepare".equals(admissionMode)
                        ? "Building context-bound Pixel admission proof…"
                        : "Checking finalized Pixel member and process key…";
                renderStatus();
                new Thread(() -> {
                    try {
                        String message;
                        if ("prepare".equals(admissionMode)) {
                            int action = getIntent().getIntExtra("admission_action", -1);
                            PixelAdmissionFlow.Prepared result = action <= 1
                                    ? PixelAdmissionFlow.prepare(this,
                                            getIntent().getStringExtra("admission_owner"),
                                            getIntent().getStringExtra("admission_signer"),
                                            getIntent().getStringExtra("admission_nonce"), action)
                                    : PixelAdmissionFlow.prepareScope(this,
                                            getIntent().getStringExtra("admission_owner"),
                                            getIntent().getStringExtra("admission_signer"),
                                            getIntent().getStringExtra("admission_nonce"),
                                            action, intentBytes32("admission_scope"));
                            message = "UNSUBMITTED DemoV1 request · expires "
                                    + result.validUntil + " UTC seconds\n"
                                    + "Context: 0x" + PixelProtocolV1.toHex(result.context)
                                    + "\nPeer point: 0x" + PixelProtocolV1.toHex(result.peerPoint)
                                    + "\nADB export: " + result.file;
                        } else if ("confirm_bootstrap".equals(admissionMode)) {
                            byte[] scope = intentBytes32("admission_scope");
                            byte[] context = intentBytes32("admission_context");
                            PixelAdmissionFlow.confirmBootstrap(this, scope, context);
                            message = "Finalized scope keys verified; seed retained in this process";
                        } else {
                            byte[] member = SupervisorService.confirmProcessPeerAdmission(this);
                            message = "Finalized admission verified for this process\n"
                                    + "Member: 0x" + PixelProtocolV1.toHex(member);
                        }
                        final String display = message;
                        runOnUiThread(() -> { baseStatus = display; renderStatus(); });
                    } catch (Exception error) {
                        runOnUiThread(() -> {
                            baseStatus = "Pixel admission failed: " + error;
                            renderStatus();
                        });
                    } finally {
                        runOnUiThread(() -> admissionButton.setEnabled(true));
                    }
                }, "no-oem-admission").start();
            });
            admissionButton.performClick();
        }
    }

    private byte[] intentBytes32(String name) {
        String value = getIntent().getStringExtra(name);
        if (value == null || !value.matches("0x[0-9a-fA-F]{64}"))
            throw new IllegalArgumentException(name + " must be 32-byte hex");
        return PixelProtocolV1.hex(value.substring(2));
    }

    private void refreshFinality() {
        new Thread(() -> {
            String message;
            try {
                org.json.JSONObject block = LightClientBridge.verifiedFinalizedBlock(this);
                SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.ROOT);
                fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
                message = "Sepolia verified finalized block #" + block.getLong("block_number")
                        + "\n" + fmt.format(new Date(block.getLong("block_timestamp") * 1000L))
                        + " · age " + block.getLong("block_age_seconds") + " seconds"
                        + "\nPolicy proof: pending";
            } catch (Throwable error) {
                String detail = error.getMessage();
                if (detail == null || detail.isEmpty())
                    detail = error.getClass().getSimpleName();
                detail = detail.replace('\n', ' ').replace('\r', ' ');
                if (detail.length() > 150) detail = detail.substring(0, 150) + "…";
                message = "Sepolia finalized block: verification unavailable\n" + detail;
            }
            final String display = message;
            runOnUiThread(() -> {
                if (stopped) return;
                finality.setText(display);
                uiHandler.postDelayed(this::refreshFinality, 60_000L);
            });
        }, "no-oem-finality").start();
    }

    @Override protected void onDestroy() {
        stopped = true;
        uiHandler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    @Override protected void onResume() {
        super.onResume();
        ensureKiosk();
    }

    @Override protected void onPause() {
        uiHandler.removeCallbacks(kioskRetry);
        super.onPause();
    }

    private void ensureKiosk() {
        uiHandler.removeCallbacks(kioskRetry);
        try {
            KioskPolicy.configure(this);
            kioskStatus = !KioskPolicy.deviceOwner(this)
                    ? "Kiosk not provisioned (device owner absent)"
                    : KioskPolicy.active(this) ? "Kiosk active (lock task)"
                    : "Device owner present; kiosk not active";
        } catch (RuntimeException e) {
            kioskStatus = "Kiosk configuration failed: " + e;
        }
        renderStatus();
        // At boot onResume may precede keyguard dismissal. Keep trying while
        // this activity is visible so kiosk starts without an ADB relaunch.
        if (KioskPolicy.deviceOwner(this) && !KioskPolicy.active(this))
            uiHandler.postDelayed(kioskRetry, 2_000L);
    }

    private void renderStatus() {
        status.setText(baseStatus + (kioskStatus.isEmpty() ? "" : "\n" + kioskStatus));
    }

    private void showResult(EvidenceDocument.Result result) {
        baseStatus = "PRE-FLIGHT ONLY · " + result.posture + " bootloader\n"
                + "CID: " + result.cid + "\n"
                + "On-phone file: " + result.file + "\n"
                + "QR address computed; content is not published yet.";
        renderStatus();
        try {
            ByteArrayOutputStream source = new ByteArrayOutputStream();
            try (InputStream in = getAssets().open("qrcode.min.js")) {
                byte[] buf = new byte[8192];
                for (int n; (n = in.read(buf)) > 0; ) source.write(buf, 0, n);
            }
            String page = "<!doctype html><html><head><meta name='viewport' "
                    + "content='width=device-width,initial-scale=1'><style>"
                    + "#qr img,#qr canvas{width:220px!important;height:220px!important}"
                    + "</style></head><body "
                    + "style='margin:0;background:white;text-align:center;padding:20px'>"
                    + "<div id='qr'></div><script>"
                    + source.toString(StandardCharsets.UTF_8.name()) + "</script><script>"
                    + "new QRCode(document.getElementById('qr'),{text:'" + result.url
                    + "',width:220,height:220,correctLevel:QRCode.CorrectLevel.M});"
                    + "</script></body></html>";
            qr.setVisibility(WebView.VISIBLE);
            qr.loadDataWithBaseURL(null, page, "text/html", "UTF-8", null);
        } catch (Exception e) {
            qr.setVisibility(WebView.GONE);
            baseStatus += "\nQR render failed: " + e;
            renderStatus();
        }
    }
}
